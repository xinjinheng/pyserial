#! python
#
# This module implements a RFC2217 compatible client. RF2217 describes a
# protocol to access serial ports over TCP/IP and allows setting the baud rate,
# modem control lines etc.
#
# This file is part of pySerial. https://github.com/pyserial/pyserial
# (C) 2001-2015 Chris Liechti <cliechti@gmx.net>
#
# SPDX-License-Identifier:    BSD-3-Clause

# TODO:
# - setting control line -> answer is not checked (had problems with one of the
#   severs). consider implementing a compatibility mode flag to make check
#   conditional
# - write timeout not implemented at all

# ###########################################################################
# observations and issues with servers
# ===========================================================================
# sredird V2.2.1
# - http://www.ibiblio.org/pub/Linux/system/serial/   sredird-2.2.2.tar.gz
# - does not acknowledge SET_CONTROL (RTS/DTR) correctly, always responding
#   [105 1] instead of the actual value.
# - SET_BAUDRATE answer contains 4 extra null bytes -> probably for larger
#   numbers than 2**32?
# - To get the signature [COM_PORT_OPTION 0] has to be sent.
# - run a server: while true; do nc -l -p 7000 -c "sredird debug /dev/ttyUSB0 /var/lock/sredir"; done
# ===========================================================================
# telnetcpcd (untested)
# - http://ftp.wayne.edu/kermit/sredird/telnetcpcd-1.09.tar.gz
# - To get the signature [COM_PORT_OPTION] w/o data has to be sent.
# ===========================================================================
# ser2net
# - does not negotiate BINARY or COM_PORT_OPTION for his side but at least
#   acknowledges that the client activates these options
# - The configuration may be that the server prints a banner. As this client
#   implementation does a flushInput on connect, this banner is hidden from
#   the user application.
# - NOTIFY_MODEMSTATE: the poll interval of the server seems to be one
#   second.
# - To get the signature [COM_PORT_OPTION 0] has to be sent.
# - run a server: run ser2net daemon, in /etc/ser2net.conf:
#     2000:telnet:0:/dev/ttyS0:9600 remctl banner
# ###########################################################################

# How to identify ports? pySerial might want to support other protocols in the
# future, so lets use an URL scheme.
# for RFC2217 compliant servers we will use this:
#    rfc2217://<host>:<port>[?option[&option...]]

from __future__ import absolute_import

import logging
import socket
import struct
import threading
import time
try:
    import urlparse
except ImportError:
    import urllib.parse as urlparse
try:
    import Queue
except ImportError:
    import queue as Queue

import serial
from serial.serialutil import SerialBase, SerialException, to_bytes, \
    iterbytes, PortNotOpenError, Timeout

# RFC 854 - Telnet Protocol
IAC = b'\xff'      # interpret as command
DONT = b'\xfe'
DO = b'\xfd'
WONT = b'\xfc'
WILL = b'\xfb'
SB = b'\xfa'       # subnegotiation begin
SE = b'\xf0'       # subnegotiation end
NOP = b'\xf1'      # No Operation

# Telnet Options
BINARY = b'\x00'       # 8-bit data path
ECHO = b'\x01'         # echo
SGA = b'\x03'          # suppress go ahead

# RFC 2217 - COM Port Control Protocol
COM_PORT_OPTION = b'\x2c'  # RFC 2217: COM port control option

# RFC 2217 - Suboption commands (Client to Server)
SET_BAUDRATE = b'\x01'
SET_DATASIZE = b'\x02'
SET_PARITY = b'\x03'
SET_STOPSIZE = b'\x04'
SET_CONTROL = b'\x05'
NOTIFY_LINESTATE = b'\x06'
NOTIFY_MODEMSTATE = b'\x07'
FLOWCONTROL_SUSPEND = b'\x08'
FLOWCONTROL_RESUME = b'\x09'
SET_LINESTATE_MASK = b'\x0a'
SET_MODEMSTATE_MASK = b'\x0b'
PURGE_DATA = b'\x0c'

# RFC 2217 - Suboption commands (Server to Client)
SERVER_SET_BAUDRATE = b'\x65'
SERVER_SET_DATASIZE = b'\x66'
SERVER_SET_PARITY = b'\x67'
SERVER_SET_STOPSIZE = b'\x68'
SERVER_SET_CONTROL = b'\x69'
SERVER_NOTIFY_LINESTATE = b'\x6a'
SERVER_NOTIFY_MODEMSTATE = b'\x6b'
SERVER_FLOWCONTROL_SUSPEND = b'\x6c'
SERVER_FLOWCONTROL_RESUME = b'\x6d'
SERVER_SET_LINESTATE_MASK = b'\x6e'
SERVER_SET_MODEMSTATE_MASK = b'\x6f'
SERVER_PURGE_DATA = b'\x70'

# RFC 2217 - Control lines (for SET_CONTROL)
SET_CONTROL_REQ_FLOW_SETTING = b'\x00'        # Request Com Port Flow Control Setting (outbound/both)
SET_CONTROL_USE_NO_FLOW_CONTROL = b'\x01'     # Use No Flow Control (outbound/both)
SET_CONTROL_USE_SW_FLOW_CONTROL = b'\x02'     # Use XON/XOFF Flow Control (outbound/both)
SET_CONTROL_USE_HW_FLOW_CONTROL = b'\x03'     # Use HARDWARE Flow Control (outbound/both)
SET_CONTROL_REQ_BREAK_STATE = b'\x04'         # Request BREAK State
SET_CONTROL_BREAK_ON = b'\x05'                # Set BREAK State ON
SET_CONTROL_BREAK_OFF = b'\x06'               # Set BREAK State OFF
SET_CONTROL_REQ_DTR = b'\x07'                 # Request DTR Signal State
SET_CONTROL_DTR_ON = b'\x08'                  # Set DTR Signal State ON
SET_CONTROL_DTR_OFF = b'\x09'                 # Set DTR Signal State OFF
SET_CONTROL_REQ_RTS = b'\x0a'                 # Request RTS Signal State
SET_CONTROL_RTS_ON = b'\x0b'                  # Set RTS Signal State ON
SET_CONTROL_RTS_OFF = b'\x0c'                 # Set RTS Signal State OFF
SET_CONTROL_REQ_FLOW_SETTING_IN = b'\x0d'     # Request Com Port Flow Control Setting (inbound)
SET_CONTROL_USE_NO_FLOW_CONTROL_IN = b'\x0e'  # Use No Flow Control (inbound)
SET_CONTROL_USE_SW_FLOW_CONTOL_IN = b'\x0f'   # Use XON/XOFF Flow Control (inbound)
SET_CONTROL_USE_HW_FLOW_CONTOL_IN = b'\x10'   # Use HARDWARE Flow Control (inbound)
SET_CONTROL_USE_DCD_FLOW_CONTROL = b'\x11'    # Use DCD Flow Control (outbound/both)
SET_CONTROL_USE_DTR_FLOW_CONTROL = b'\x12'    # Use DTR Flow Control (inbound)
SET_CONTROL_USE_DSR_FLOW_CONTROL = b'\x13'    # Use DSR Flow Control (outbound/both)

# RFC 2217 - Parity mapping
RFC2217_PARITY_MAP = {
    serial.PARITY_NONE: 1,
    serial.PARITY_ODD: 2,
    serial.PARITY_EVEN: 3,
    serial.PARITY_MARK: 4,
    serial.PARITY_SPACE: 5,
}
RFC2217_REVERSE_PARITY_MAP = dict((v, k) for k, v in RFC2217_PARITY_MAP.items())

# RFC 2217 - Stop bits mapping
RFC2217_STOPBIT_MAP = {
    serial.STOPBITS_ONE: 1,
    serial.STOPBITS_ONE_POINT_FIVE: 3,
    serial.STOPBITS_TWO: 2,
}
RFC2217_REVERSE_STOPBIT_MAP = dict((v, k) for k, v in RFC2217_STOPBIT_MAP.items())

# RFC 2217 - Line state bits
LINESTATE_MASK_TIMEOUT = 128        # Time-out Error
LINESTATE_MASK_SHIFTREG_EMPTY = 64  # Transfer Shift Register Empty
LINESTATE_MASK_TRANSREG_EMPTY = 32  # Transfer Holding Register Empty
LINESTATE_MASK_BREAK_DETECT = 16    # Break-detect Error
LINESTATE_MASK_FRAMING_ERROR = 8    # Framing Error
LINESTATE_MASK_PARTIY_ERROR = 4     # Parity Error
LINESTATE_MASK_OVERRUN_ERROR = 2    # Overrun Error
LINESTATE_MASK_DATA_READY = 1       # Data Ready

# RFC 2217 - Modem state bits
MODEMSTATE_MASK_CD = 128            # Receive Line Signal Detect (also known as Carrier Detect)
MODEMSTATE_MASK_RI = 64             # Ring Indicator
MODEMSTATE_MASK_DSR = 32            # Data-Set-Ready Signal State
MODEMSTATE_MASK_CTS = 16            # Clear-To-Send Signal State
MODEMSTATE_MASK_CD_CHANGE = 8       # Delta Receive Line Signal Detect
MODEMSTATE_MASK_RI_CHANGE = 4       # Trailing-edge Ring Detector
MODEMSTATE_MASK_DSR_CHANGE = 2      # Delta Data-Set-Ready
MODEMSTATE_MASK_CTS_CHANGE = 1      # Delta Clear-To-Send

# RFC 2217 - Purge commands
PURGE_RECEIVE_BUFFER = b'\x01'      # Purge access server receive data buffer
PURGE_TRANSMIT_BUFFER = b'\x02'     # Purge access server transmit data buffer
PURGE_BOTH_BUFFERS = b'\x03'        # Purge both the access server receive data buffer and the access server transmit data buffer

# Telnet Option states
INACTIVE = 0
REQUESTED = 1
ACTIVE = 2

# States for telnet state machine
M_NORMAL = 0
M_IAC = 1
M_WILL = 2
M_WONT = 3
M_DO = 4
M_DONT = 5
M_SB = 6
M_IAC_SB = 7

# Map client commands to server acknowledgments
RFC2217_ANSWER_MAP = {
    SET_BAUDRATE: SERVER_SET_BAUDRATE,
    SET_DATASIZE: SERVER_SET_DATASIZE,
    SET_PARITY: SERVER_SET_PARITY,
    SET_STOPSIZE: SERVER_SET_STOPSIZE,
    SET_CONTROL: SERVER_SET_CONTROL,
    NOTIFY_LINESTATE: SERVER_NOTIFY_LINESTATE,
    NOTIFY_MODEMSTATE: SERVER_NOTIFY_MODEMSTATE,
    FLOWCONTROL_SUSPEND: SERVER_FLOWCONTROL_SUSPEND,
    FLOWCONTROL_RESUME: SERVER_FLOWCONTROL_RESUME,
    SET_LINESTATE_MASK: SERVER_SET_LINESTATE_MASK,
    SET_MODEMSTATE_MASK: SERVER_SET_MODEMSTATE_MASK,
    PURGE_DATA: SERVER_PURGE_DATA,
}

class RFC2217ConnectionError(SerialException):
    """Exception raised for connection-related errors in RFC2217 client."""
    pass

class RFC2217TimeoutError(SerialException):
    """Exception raised for timeout-related errors in RFC2217 client."""
    pass

class TelnetOption(object):
    """Handles a single telnet option."""

    def __init__(self, serial_instance, name, option, my_yes, my_no, his_yes, his_no, state):
        self.serial = serial_instance
        self.name = name
        self.option = option
        self.my_yes = my_yes
        self.my_no = my_no
        self.his_yes = his_yes
        self.his_no = his_no
        self.state = state
        self.active = False
        self.activation_callback = None

    def __repr__(self):
        return "TelnetOption({!r}, {!r}, state={!r}, active={!r})"\
            .format(self.name, self.option, self.state, self.active)

    def process(self, command):
        """Process incoming commands."""
        if command == self.his_yes:
            if self.state == REQUESTED:
                self.active = True
                self.state = ACTIVE
                if self.serial.logger:
                    self.serial.logger.info("{} active".format(self.name))
                if self.activation_callback:
                    self.activation_callback()
            elif self.state == INACTIVE:
                self.active = True
                self.state = ACTIVE
                self.serial.telnet_send_option(self.my_yes, self.option)
                if self.serial.logger:
                    self.serial.logger.info("{} activated by remote".format(self.name))
                if self.activation_callback:
                    self.activation_callback()
            return True
        elif command == self.his_no:
            if self.state == REQUESTED:
                self.active = False
                self.state = INACTIVE
                if self.serial.logger:
                    self.serial.logger.info("{} refused".format(self.name))
            elif self.state == ACTIVE:
                self.active = False
                self.state = INACTIVE
                self.serial.telnet_send_option(self.my_no, self.option)
                if self.serial.logger:
                    self.serial.logger.info("{} deactivated by remote".format(self.name))
            return True
        return False

class TelnetSubnegotiation(object):
    """Handles subnegotiation for RFC 2217."""

    def __init__(self, serial_instance, name, option, ack_option=None):
        if ack_option is None:
            ack_option = option
        self.serial = serial_instance
        self.name = name
        self.option = option
        self.value = None
        self.ack_option = ack_option
        self.state = INACTIVE

    def __repr__(self):
        return "TelnetSubnegotiation({!r}, {!r}, state={!r})"\
            .format(self.name, self.option, self.state)

    def set(self, value):
        """Send command to set this option."""
        self.value = value
        self.state = REQUESTED
        self.serial.rfc2217_send_subnegotiation(self.option, self.value)
        if self.serial.logger:
            self.serial.logger.debug("SB Requesting {} -> {!r}".format(self.name, self.value))

    def is_ready(self):
        """Check if answer from server has been received."""
        if self.state == 3:  # REALLY_INACTIVE
            raise ValueError("remote rejected value for option {!r}".format(self.name))
        return self.state == ACTIVE
    
    # Add property to have a similar interface as TelnetOption
    active = property(is_ready)

    def wait(self, timeout=None):
        """Wait until the subnegotiation has been acknowledged or timeout."""
        if timeout is None:
            timeout = self.serial._command_response_timeout
        timeout_timer = Timeout(timeout)
        while not timeout_timer.expired():
            time.sleep(0.05)    # prevent 100% CPU load
            if self.is_ready():
                break
        else:
            raise RFC2217TimeoutError("timeout while waiting for option {!r} after {:.1f} seconds".format(self.name, timeout))

    def check_answer(self, suboption):
        """Check if answer is what we expected."""
        if self.value == suboption[:len(self.value)]:
            self.state = ACTIVE
        else:
            self.state = 3  # REALLY_INACTIVE
        if self.serial.logger:
            self.serial.logger.debug("SB Answer {} -> {!r} -> {}".format(self.name, suboption, self.state))

class Serial(SerialBase):
    """Serial port implementation for RFC 2217 remote serial ports."""

    BAUDRATES = (50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800,
                 9600, 19200, 38400, 57600, 115200)

    def __init__(self, *args, **kwargs):
        self._thread = None
        self._socket = None
        self._linestate = 0
        self._modemstate = None
        self._modemstate_timeout = Timeout(-1)
        self._remote_suspend_flow = False
        self._write_lock = None
        self.logger = None
        self._ignore_set_control_answer = False
        self._poll_modem_state = False
        self._network_timeout = 3
        self._telnet_options = None
        self._rfc2217_port_settings = None
        self._rfc2217_options = None
        self._read_buffer = None
        
        # New timeout parameters for layered timeout handling
        self._connect_timeout = 5.0
        self._read_write_timeout = 10.0
        self._command_response_timeout = 3.0
        
        # New parameters for smart reconnection mechanism
        self._max_reconnect_attempts = 5
        self._reconnect_delay = 2.0
        self._reconnect_strategy = 'fixed'  # 'fixed' or 'exponential'
        self._heartbeat_interval = 0.0  # 0 means no heartbeat
        self._idle_timeout = 0.0  # 0 means no idle timeout
        self._reconnect_attempts = 0
        self._last_activity_time = time.time()
        self._heartbeat_thread = None
        self._idle_timeout_thread = None
        self._is_reconnecting = False
        self._port_config = None  # To store port configuration for reconnection
        
        super(Serial, self).__init__(*args, **kwargs)  # must be last call in case of auto-open

    def open(self):
        """\
        Open port with current settings. This may throw a SerialException
        if the port cannot be opened.
        """
        self.logger = None
        self._ignore_set_control_answer = False
        self._poll_modem_state = False
        self._network_timeout = 3
        if self._port is None:
            raise SerialException("Port must be configured before it can be used.")
        if self.is_open:
            raise SerialException("Port is already open.")
        try:
            self._socket = socket.create_connection(self.from_url(self.portstr), timeout=self._connect_timeout)
            self._socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except socket.timeout:
            self._socket = None
            raise RFC2217TimeoutError("Connection timeout to server {} after {:.1f} seconds".format(self.portstr, self._connect_timeout))
        except Exception as msg:
            self._socket = None
            raise RFC2217ConnectionError("Could not open port {}: {}".format(self.portstr, msg))

        # use a thread save queue as buffer. it also simplifies implementing
        # the read timeout
        self._read_buffer = Queue.Queue()
        # to ensure that user writes does not interfere with internal
        # telnet/rfc2217 options establish a lock
        self._write_lock = threading.Lock()
        # name the following separately so that, below, a check can be easily done
        mandadory_options = [
            TelnetOption(self, 'we-BINARY', BINARY, WILL, WONT, DO, DONT, INACTIVE),
            TelnetOption(self, 'we-RFC2217', COM_PORT_OPTION, WILL, WONT, DO, DONT, REQUESTED),
        ]
        # all supported telnet options
        self._telnet_options = [
            TelnetOption(self, 'ECHO', ECHO, DO, DONT, WILL, WONT, REQUESTED),
            TelnetOption(self, 'we-SGA', SGA, WILL, WONT, DO, DONT, REQUESTED),
            TelnetOption(self, 'they-SGA', SGA, DO, DONT, WILL, WONT, REQUESTED),
            TelnetOption(self, 'they-BINARY', BINARY, DO, DONT, WILL, WONT, INACTIVE),
            TelnetOption(self, 'they-RFC2217', COM_PORT_OPTION, DO, DONT, WILL, WONT, REQUESTED),
        ] + mandadory_options
        # RFC 2217 specific states
        # COM port settings
        self._rfc2217_port_settings = {
            'baudrate': TelnetSubnegotiation(self, 'baudrate', SET_BAUDRATE, SERVER_SET_BAUDRATE),
            'datasize': TelnetSubnegotiation(self, 'datasize', SET_DATASIZE, SERVER_SET_DATASIZE),
            'parity':   TelnetSubnegotiation(self, 'parity',   SET_PARITY,   SERVER_SET_PARITY),
            'stopsize': TelnetSubnegotiation(self, 'stopsize', SET_STOPSIZE, SERVER_SET_STOPSIZE),
        }
        # There are more subnegotiation objects, combine all in one dictionary
        # for easy access
        self._rfc2217_options = {
            'purge':    TelnetSubnegotiation(self, 'purge',    PURGE_DATA,   SERVER_PURGE_DATA),
            'control':  TelnetSubnegotiation(self, 'control',  SET_CONTROL,  SERVER_SET_CONTROL),
        }
        self._rfc2217_options.update(self._rfc2217_port_settings)
        # cache for line and modem states that the server sends to us
        self._linestate = 0
        self._modemstate = None
        self._modemstate_timeout = Timeout(-1)
        # RFC 2217 flow control between server and client
        self._remote_suspend_flow = False

        self.is_open = True
        self._thread = threading.Thread(target=self._telnet_read_loop)
        self._thread.daemon = True
        self._thread.setName('pySerial RFC 2217 reader thread for {}'.format(self._port))
        self._thread.start()
        
        # Update last activity time after successful connection
        self._last_activity_time = time.time()

        try:    # must clean-up if open fails
            # negotiate Telnet/RFC 2217 -> send initial requests
            for option in self._telnet_options:
                if option.state is REQUESTED:
                    self.telnet_send_option(option.send_yes, option.option)
            # now wait until important options are negotiated
            timeout = Timeout(self._network_timeout)
            while not timeout.expired():
                time.sleep(0.05)    # prevent 100% CPU load
                if sum(o.active for o in mandadory_options) == sum(o.state != INACTIVE for o in mandadory_options):
                    break
            else:
                raise SerialException(
                    "Remote does not seem to support RFC2217 or BINARY mode {!r}".format(mandadory_options))
            if self.logger:
                self.logger.info("Negotiated options: {}".format(self._telnet_options))

            # fine, go on, set RFC 2217 specific things
            self._reconfigure_port()
            # all things set up get, now a clean start
            if not self._dsrdtr:
                self._update_dtr_state()
            if not self._rtscts:
                self._update_rts_state()
            self.reset_input_buffer()
            self.reset_output_buffer()
            
            # Save port configuration for reconnection
            self._port_config = {
                'baudrate': self._baudrate,
                'bytesize': self._bytesize,
                'parity': self._parity,
                'stopbits': self._stopbits,
                'xonxoff': self._xonxoff,
                'rtscts': self._rtscts,
                'dsrdtr': self._dsrdtr,
                'rts_state': self._rts_state,
                'dtr_state': self._dtr_state,
                'break_state': self._break_state
            }
            
            # Reset reconnect attempts
            self._reconnect_attempts = 0
            
            # Start heartbeat and idle timeout threads if configured
            self._start_heartbeat_thread()
            self._start_idle_timeout_thread()
            
            if self.logger:
                self.logger.info("Port opened successfully, configuration saved for reconnection")
        except:
            self.close()
            raise

    def _reconfigure_port(self):
        """Set communication parameters on opened port."""
        if self._socket is None:
            raise SerialException("Can only operate on open ports")

        if self._write_timeout is not None:
            raise NotImplementedError('write_timeout is currently not supported')

        # Setup the connection
        # To get good performance, all parameter changes are sent first...
        if not 0 < self._baudrate < 2 ** 32:
            raise ValueError("invalid baudrate: {!r}".format(self._baudrate))
        self._rfc2217_port_settings['baudrate'].set(struct.pack(b'!I', self._baudrate))
        self._rfc2217_port_settings['datasize'].set(struct.pack(b'!B', self._bytesize))
        self._rfc2217_port_settings['parity'].set(struct.pack(b'!B', RFC2217_PARITY_MAP[self._parity]))
        self._rfc2217_port_settings['stopsize'].set(struct.pack(b'!B', RFC2217_STOPBIT_MAP[self._stopbits]))
        
        # Update port configuration for reconnection
        if self._port_config:
            self._port_config.update({
                'baudrate': self._baudrate,
                'bytesize': self._bytesize,
                'parity': self._parity,
                'stopbits': self._stopbits
            })
            if self.logger:
                self.logger.info("Port configuration updated")

        # And now wait until parameters are active
        items = self._rfc2217_port_settings.values()
        if self.logger:
            self.logger.debug("Negotiating settings: {}".format(items))
        timeout = Timeout(self._network_timeout)
        while not timeout.expired():
            time.sleep(0.05)    # Prevent 100% CPU load
            if sum(o.active for o in items) == len(items):
                break
        else:
            raise SerialException("Remote does not accept parameter change (RFC2217): {!r}".format(items))
        if self.logger:
            self.logger.info("Negotiated settings: {}".format(items))

        if self._rtscts and self._xonxoff:
            raise ValueError('xonxoff and rtscts together are not supported')
        elif self._rtscts:
            self.rfc2217_set_control(SET_CONTROL_USE_HW_FLOW_CONTROL)
        elif self._xonxoff:
            self.rfc2217_set_control(SET_CONTROL_USE_SW_FLOW_CONTROL)
        else:
            self.rfc2217_set_control(SET_CONTROL_USE_NO_FLOW_CONTROL)

    def _reconnect(self):
        """Attempt to reconnect to the server"""
        if self._is_reconnecting:
            if self.logger:
                self.logger.info("Already in reconnection process")
            return False
            
        if self._reconnect_attempts >= self._max_reconnect_attempts:
            if self.logger:
                self.logger.error(f"Max reconnection attempts ({self._max_reconnect_attempts}) reached")
            return False
            
        self._is_reconnecting = True
        self._reconnect_attempts += 1
        
        # Calculate delay based on strategy
        if self._reconnect_strategy == 'fixed':
            delay = self._reconnect_delay
        else:  # exponential
            delay = self._reconnect_delay * (2 ** (self._reconnect_attempts - 1))
        
        if self.logger:
            self.logger.info(f"Attempting reconnection {self._reconnect_attempts}/{self._max_reconnect_attempts} after {delay:.2f} seconds")
        
        time.sleep(delay)
        
        try:
            # Close existing connection
            self.close()
            
            # Reopen connection
            self.open()
            
            # Restore port configuration
            if self._port_config:
                if self.logger:
                    self.logger.info("Restoring port configuration after reconnection")
                
                # Restore basic port settings
                self.baudrate = self._port_config['baudrate']
                self.bytesize = self._port_config['bytesize']
                self.parity = self._port_config['parity']
                self.stopbits = self._port_config['stopbits']
                self.xonxoff = self._port_config['xonxoff']
                self.rtscts = self._port_config['rtscts']
                self.dsrdtr = self._port_config['dsrdtr']
                
                # Restore control signal states
                self.rts = self._port_config['rts_state']
                self.dtr = self._port_config['dtr_state']
                if self._port_config['break_state']:
                    self.send_break()
            
            if self.logger:
                self.logger.info("Reconnection successful")
            
            return True
        except Exception as e:
            if self.logger:
                self.logger.error(f"Reconnection attempt {self._reconnect_attempts} failed: {e}")
            
            self._is_reconnecting = False
            return False

    def close(self):
        """Close port"""
        self.is_open = False
        
        # Stop heartbeat and idle timeout threads
        self._stop_heartbeat_thread()
        self._stop_idle_timeout_thread()
        
        if self._socket:
            try:
                self._socket.shutdown(socket.SHUT_RDWR)
                self._socket.close()
            except:
                # ignore errors.
                pass
            self._socket = None
        if self._thread:
            self._thread.join(7)
            self._thread = None

    def from_url(self, url):
        """extract host and port from URL string and process options."""
        parts = urlparse.urlsplit(url)
        if parts.scheme != 'rfc2217':
            raise SerialException(
                'expected a string in the form "rfc2217://<host>:<port>[?option[&option...]]": '
                'not starting with rfc2217:// ({!r})'.format(parts.scheme))
        
        try:
            # Process options from URL query
            for option, values in urlparse.parse_qs(parts.query, True).items():
                value = values[-1]
                if option == 'logging':
                    import logging
                    logging.basicConfig()
                    self.logger = logging.getLogger('pySerial.rfc2217')
                    self.logger.setLevel({
                        'debug': logging.DEBUG,
                        'info': logging.INFO,
                        'warning': logging.WARNING,
                        'error': logging.ERROR,
                    }[value])
                elif option == 'timeout':
                    self._network_timeout = float(value)
                elif option == 'ignore_set_control_answer':
                    self._ignore_set_control_answer = (value.lower() in ('true', 'yes', '1'))
                elif option == 'poll_modem_state':
                    self._poll_modem_state = (value.lower() in ('true', 'yes', '1'))
                elif option == 'connect_timeout':
                    self._connect_timeout = float(value)
                elif option == 'read_write_timeout':
                    self._read_write_timeout = float(value)
                elif option == 'command_response_timeout':
                    self._command_response_timeout = float(value)
                elif option == 'max_reconnect':
                    self._max_reconnect_attempts = int(value)
                elif option == 'reconnect_delay':
                    self._reconnect_delay = float(value)
                elif option == 'reconnect_strategy':
                    self._reconnect_strategy = value.lower()
                    if self._reconnect_strategy not in ['fixed', 'exponential']:
                        raise ValueError('unknown reconnect strategy: {!r}'.format(value))
                elif option == 'heartbeat':
                    self._heartbeat_interval = float(value)
                elif option == 'idle_timeout':
                    self._idle_timeout = float(value)
                else:
                    if self.logger:
                        self.logger.warning("ignoring unknown option: %s", option)
            
            if not 0 <= parts.port < 65536:
                raise ValueError("port not in range 0...65535")
        except ValueError as e:
            raise SerialException(
                'expected a string in the form "rfc2217://<host>:<port>[?option[&option...]]": {}'.format(e))
        
        host = parts.hostname
        if not host:
            raise SerialException("host not specified in URL")
            
        port = parts.port or 2217
        return (host, port)

    def _start_heartbeat_thread(self):
        """Start heartbeat thread if configured"""
        if self._heartbeat_interval > 0 and not self._heartbeat_thread:
            self._heartbeat_thread = threading.Thread(target=self._heartbeat_loop)
            self._heartbeat_thread.daemon = True
            self._heartbeat_thread.setName('pySerial RFC 2217 heartbeat thread for {}'.format(self._port))
            self._heartbeat_thread.start()
            if self.logger:
                self.logger.info("Heartbeat thread started with interval {:.1f} seconds".format(self._heartbeat_interval))

    def _stop_heartbeat_thread(self):
        """Stop heartbeat thread"""
        if self._heartbeat_thread:
            self._heartbeat_thread.join(2)
            self._heartbeat_thread = None
            if self.logger:
                self.logger.info("Heartbeat thread stopped")

    def _heartbeat_loop(self):
        """Heartbeat loop to check connection health"""
        while self.is_open:
            try:
                # Send NOP command to check connection
                self.telnet_send_option(IAC, b'\xf1')  # NOP
                if self.logger:
                    self.logger.debug("Heartbeat sent")
                
                time.sleep(self._heartbeat_interval)
            except Exception as e:
                if self.logger:
                    self.logger.error(f"Heartbeat failed: {e}")
                
                # Try to reconnect
                if self.is_open and self._reconnect_attempts < self._max_reconnect_attempts:
                    if self.logger:
                        self.logger.warning("Heartbeat failed, attempting reconnection")
                    
                    if self._reconnect():
                        # Reconnection successful, continue heartbeat
                        continue
                    else:
                        # Reconnection failed, exit loop
                        break
                else:
                    # Max reconnection attempts reached or port closed
                    break
        
        self._heartbeat_thread = None

    def _start_idle_timeout_thread(self):
        """Start idle timeout thread if configured"""
        if self._idle_timeout > 0 and not self._idle_timeout_thread:
            self._idle_timeout_thread = threading.Thread(target=self._idle_timeout_loop)
            self._idle_timeout_thread.daemon = True
            self._idle_timeout_thread.setName('pySerial RFC 2217 idle timeout thread for {}'.format(self._port))
            self._idle_timeout_thread.start()
            if self.logger:
                self.logger.info("Idle timeout thread started with timeout {:.1f} seconds".format(self._idle_timeout))

    def _stop_idle_timeout_thread(self):
        """Stop idle timeout thread"""
        if self._idle_timeout_thread:
            self._idle_timeout_thread.join(2)
            self._idle_timeout_thread = None
            if self.logger:
                self.logger.info("Idle timeout thread stopped")

    def _idle_timeout_loop(self):
        """Idle timeout loop to check connection activity"""
        while self.is_open:
            try:
                # Check if connection is idle
                if time.time() - self._last_activity_time > self._idle_timeout:
                    if self.logger:
                        self.logger.warning("Connection idle for {:.1f} seconds, closing connection".format(self._idle_timeout))
                    
                    self.close()
                    break
                
                time.sleep(1)
            except Exception as e:
                if self.logger:
                    self.logger.error(f"Idle timeout check failed: {e}")
                break
        
        self._idle_timeout_thread = None

    @property
    def in_waiting(self):
        """Return the number of bytes currently in the input buffer."""
        if not self.is_open:
            raise PortNotOpenError()
        return self._read_buffer.qsize()

    def read(self, size=1):
        """\
        Read size bytes from the serial port. If a timeout is set it may
        return less characters as requested. With no timeout it will block
        until the requested number of bytes is read.
        """
        if not self.is_open:
            raise PortNotOpenError()
        
        # Update last activity time
        self._last_activity_time = time.time()
        
        data = bytearray()
        try:
            # Use read_write_timeout for read operations
            timeout = Timeout(self._read_write_timeout)
            while len(data) < size:
                if self._thread is None or not self._thread.is_alive():
                    raise RFC2217ConnectionError('connection failed (reader thread died)')
                buf = self._read_buffer.get(True, timeout.time_left())
                if buf is None:
                    raise RFC2217ConnectionError('connection lost')
                data += buf
                if timeout.expired():
                    break
        except Queue.Empty:  # -> timeout
            # Try to reconnect if read timeout occurs
            if self._reconnect_attempts < self._max_reconnect_attempts:
                if self.logger:
                    self.logger.warning("Read timeout, attempting reconnection")
                if self._reconnect():
                    # Reconnection successful, try reading again
                    return self.read(size)
            raise RFC2217TimeoutError('read timeout after {:.1f} seconds'.format(self._read_write_timeout))
        except RFC2217ConnectionError as e:
            # Try to reconnect if connection error occurs
            if self._reconnect_attempts < self._max_reconnect_attempts:
                if self.logger:
                    self.logger.warning(f"Connection error during read: {e}, attempting reconnection")
                if self._reconnect():
                    # Reconnection successful, try reading again
                    return self.read(size)
            raise
        return bytes(data)

    def write(self, data):
        """Output the given byte string over the serial port."""
        if not self.is_open:
            raise PortNotOpenError()
        
        # Update last activity time
        self._last_activity_time = time.time()
        
        data = to_bytes(data)
        if not data:
            return 0
        
        # Escape IAC characters (double them)
        data = data.replace(IAC, IAC + IAC)
        
        with self._write_lock:
            try:
                # Use read_write_timeout for write operations
                self._socket.settimeout(self._read_write_timeout)
                self._socket.sendall(data)
            except socket.timeout:
                # Try to reconnect if write timeout occurs
                if self._reconnect_attempts < self._max_reconnect_attempts:
                    if self.logger:
                        self.logger.warning("Write timeout, attempting reconnection")
                    if self._reconnect():
                        # Reconnection successful, try writing again
                        return self.write(data)
                raise RFC2217TimeoutError('write timeout after {:.1f} seconds'.format(self._read_write_timeout))
            except socket.error as e:
                # Try to reconnect if connection error occurs
                if self._reconnect_attempts < self._max_reconnect_attempts:
                    if self.logger:
                        self.logger.warning(f"Connection error during write: {e}, attempting reconnection")
                    if self._reconnect():
                        # Reconnection successful, try writing again
                        return self.write(data)
                raise RFC2217ConnectionError('write failed: {}'.format(e))
            finally:
                # Reset socket timeout to None for normal operation
                self._socket.settimeout(None)
        return len(data)

    def reset_input_buffer(self):
        """Clear input buffer, discarding all data in the buffer."""
        if not self.is_open:
            raise PortNotOpenError()
        self.rfc2217_send_purge(PURGE_RECEIVE_BUFFER)
        # Empty local read buffer
        try:
            while True:
                self._read_buffer.get(False)
        except Queue.Empty:
            pass

    def reset_output_buffer(self):
        """Clear output buffer, aborting the current output and discarding all
        data in the buffer."""
        if not self.is_open:
            raise PortNotOpenError()
        self.rfc2217_send_purge(PURGE_TRANSMIT_BUFFER)

    def flush(self):
        """Wait until all data is written."""
        if not self.is_open:
            raise PortNotOpenError()
        # There is nothing to flush in this implementation.
        # This function is here for compatibility only.

    def _update_break_state(self):
        """\
        Set break: Controls TXD. When active, no transmitting is possible.
        """
        if not self.is_open:
            raise PortNotOpenError()
        if self.logger:
            self.logger.info('set BREAK to {}'.format('active' if self._break_state else 'inactive'))
        if self._break_state:
            self.rfc2217_set_control(SET_CONTROL_BREAK_ON)
        else:
            self.rfc2217_set_control(SET_CONTROL_BREAK_OFF)
        
        # Update port configuration for reconnection
        if self._port_config:
            self._port_config['break_state'] = self._break_state
            if self.logger:
                self.logger.info("Break state updated in port configuration")

    def _update_rts_state(self):
        """Set terminal status line: Request To Send."""
        if not self.is_open:
            raise PortNotOpenError()
        if self.logger:
            self.logger.info('set RTS to {}'.format('active' if self._rts_state else 'inactive'))
        if self._rts_state:
            self.rfc2217_set_control(SET_CONTROL_RTS_ON)
        else:
            self.rfc2217_set_control(SET_CONTROL_RTS_OFF)
        
        # Update port configuration for reconnection
        if self._port_config:
            self._port_config['rts_state'] = self._rts_state
            if self.logger:
                self.logger.info("RTS state updated in port configuration")

    def _update_dtr_state(self):
        """Set terminal status line: Data Terminal Ready."""
        if not self.is_open:
            raise PortNotOpenError()
        if self.logger:
            self.logger.info('set DTR to {}'.format('active' if self._dtr_state else 'inactive'))
        
        # Update port configuration for reconnection
        if self._port_config:
            self._port_config['dtr_state'] = self._dtr_state
            if self.logger:
                self.logger.info("DTR state updated in port configuration")
        if self._dtr_state:
            self.rfc2217_set_control(SET_CONTROL_DTR_ON)
        else:
            self.rfc2217_set_control(SET_CONTROL_DTR_OFF)

    @property
    def cts(self):
        """Read terminal status line: Clear To Send."""
        if not self.is_open:
            raise PortNotOpenError()
        return bool(self.get_modem_state() & MODEMSTATE_MASK_CTS)

    @property
    def dsr(self):
        """Read terminal status line: Data Set Ready."""
        if not self.is_open:
            raise PortNotOpenError()
        return bool(self.get_modem_state() & MODEMSTATE_MASK_DSR)

    @property
    def ri(self):
        """Read terminal status line: Ring Indicator."""
        if not self.is_open:
            raise PortNotOpenError()
        return bool(self.get_modem_state() & MODEMSTATE_MASK_RI)

    @property
    def cd(self):
        """Read terminal status line: Carrier Detect."""
        if not self.is_open:
            raise PortNotOpenError()
        return bool(self.get_modem_state() & MODEMSTATE_MASK_CD)

    # - - - platform specific - - -
    # None so far

    # - - - RFC2217 specific - - -

    def _telnet_read_loop(self):
        """Read loop for the socket."""
        mode = M_NORMAL
        suboption = None
        telnet_command = None
        try:
            while self.is_open:
                try:
                    data = self._socket.recv(1024)
                except socket.timeout:
                    # Just need to get out of recv from time to time to check if still alive
                    continue
                except socket.error as e:
                    # Connection fails -> try to reconnect
                    if self.logger:
                        self.logger.debug("socket error in reader thread: {}".format(e))
                    
                    # Try to reconnect if we're still in open state
                    if self.is_open and self._reconnect_attempts < self._max_reconnect_attempts:
                        if self.logger:
                            self.logger.warning("Connection lost in reader thread, attempting reconnection")
                        
                        # Try to reconnect
                        if self._reconnect():
                            # Reconnection successful, reset loop state
                            mode = M_NORMAL
                            suboption = None
                            telnet_command = None
                            if self.logger:
                                self.logger.info("Reconnection successful, reader thread resumed")
                            continue
                    else:
                        # Max reconnection attempts reached or port closed
                        break
                if not data:
                    # Connection closed by server -> try to reconnect
                    if self.logger:
                        self.logger.debug("connection closed by server")
                    
                    # Try to reconnect if we're still in open state
                    if self.is_open and self._reconnect_attempts < self._max_reconnect_attempts:
                        if self.logger:
                            self.logger.warning("Connection closed by server, attempting reconnection")
                        
                        # Try to reconnect
                        if self._reconnect():
                            # Reconnection successful, reset loop state
                            mode = M_NORMAL
                            suboption = None
                            telnet_command = None
                            if self.logger:
                                self.logger.info("Reconnection successful, reader thread resumed")
                            continue
                    else:
                        # Max reconnection attempts reached or port closed
                        break
                # Process received data
                for byte in iterbytes(data):
                    if mode == M_NORMAL:
                        if byte == IAC:
                            mode = M_IAC
                        else:
                            if suboption is not None:
                                suboption.append(byte)
                            else:
                                self._read_buffer.put(byte)
                    elif mode == M_IAC:
                        if byte == IAC:
                            # Interpret as command doubled -> insert character itself
                            if suboption is not None:
                                suboption.append(IAC)
                            else:
                                self._read_buffer.put(IAC)
                            mode = M_NORMAL
                        elif byte == SB:
                            # Sub option start
                            suboption = bytearray()
                            mode = M_NORMAL
                        elif byte == SE:
                            # Sub option end -> process it now
                            self._telnet_process_subnegotiation(bytes(suboption))
                            suboption = None
                            mode = M_NORMAL
                        elif byte in (DO, DONT, WILL, WONT):
                            # Negotiation
                            telnet_command = byte
                            mode = M_DO if byte == DO else M_DONT if byte == DONT else M_WILL if byte == WILL else M_WONT
                        else:
                            # Other telnet commands
                            self._telnet_process_command(byte)
                            mode = M_NORMAL
                    elif mode in (M_WILL, M_WONT, M_DO, M_DONT):
                        # Process option commands
                        self._telnet_negotiate_option(telnet_command, byte)
                        mode = M_NORMAL
        except Exception as e:
            if self.logger:
                self.logger.error("exception in reader thread: {}".format(e))
            # Invalidate connection
            if self.is_open:
                self._read_buffer.put(None)

    def _telnet_process_command(self, command):
        """Process commands other than DO, DONT, WILL, WONT."""
        # Currently none. RFC2217 only uses negotiation and subnegotiation.
        if self.logger:
            self.logger.warning("ignoring Telnet command: {!r}".format(command))

    def _telnet_negotiate_option(self, command, option):
        """Process incoming DO, DONT, WILL, WONT."""
        # Check our registered telnet options and forward command to them
        known = False
        for item in self._telnet_options:
            # Can have more than one match! as some options are duplicated for 'us' and 'them'
            if item.option == option:
                item.process(command)
                known = True
        if not known:
            # Handle unknown options
            # Only answer to positive requests and deny them
            if command == WILL or command == DO:
                self.telnet_send_option((DONT if command == WILL else WONT), option)
                if self.logger:
                    self.logger.warning("rejected Telnet option: {!r}".format(option))

    def _telnet_process_subnegotiation(self, suboption):
        """Process subnegotiation, the data between IAC SB and IAC SE."""
        if suboption[0:1] == COM_PORT_OPTION:
            if suboption[1:2] == SERVER_NOTIFY_LINESTATE and len(suboption) >= 3:
                self._linestate = ord(suboption[2:3])  # ensure it is a number
                if self.logger:
                    self.logger.info("NOTIFY_LINESTATE: {}".format(self._linestate))
            elif suboption[1:2] == SERVER_NOTIFY_MODEMSTATE and len(suboption) >= 3:
                self._modemstate = ord(suboption[2:3])  # ensure it is a number
                if self.logger:
                    self.logger.info("NOTIFY_MODEMSTATE: {}".format(self._modemstate))
                # Update time when we think that a poll would make sense
                self._modemstate_timeout.restart(0.3)
            elif suboption[1:2] == FLOWCONTROL_SUSPEND:
                self._remote_suspend_flow = True
            elif suboption[1:2] == FLOWCONTROL_RESUME:
                self._remote_suspend_flow = False
            else:
                for item in self._rfc2217_options.values():
                    if item.ack_option == suboption[1:2]:
                        item.check_answer(bytes(suboption[2:]))
                        break
                else:
                    if self.logger:
                        self.logger.warning("ignoring COM_PORT_OPTION: {!r}".format(suboption))
        else:
            if self.logger:
                self.logger.warning("ignoring subnegotiation: {!r}".format(suboption))

    def _internal_raw_write(self, data):
        """Internal socket write with no data escaping. Used to send telnet stuff."""
        with self._write_lock:
            self._socket.sendall(data)

    def telnet_send_option(self, action, option):
        """Send DO, DONT, WILL, WONT."""
        self._internal_raw_write(IAC + action + option)

    def rfc2217_send_subnegotiation(self, option, value=b''):
        """Subnegotiation of RFC2217 parameters."""
        value = value.replace(IAC, IAC + IAC)
        self._internal_raw_write(IAC + SB + COM_PORT_OPTION + option + value + IAC + SE)

    def rfc2217_send_purge(self, value):
        """Send purge request to the remote."""
        item = self._rfc2217_options['purge']
        item.set(value)  # Transmit desired purge type
        item.wait(self._command_response_timeout)  # Wait for acknowledge from the server

    def rfc2217_set_control(self, value):
        """Transmit change of control line to remote."""
        item = self._rfc2217_options['control']
        item.set(value)  # Transmit desired control type
        if self._ignore_set_control_answer:
            # Answers are ignored when option is set. Compatibility mode for
            # servers that answer, but not the expected one... (or no answer
            # at all) i.e. sredird
            time.sleep(0.1)  # This helps getting the unit tests passed
        else:
            item.wait(self._command_response_timeout)  # Wait for acknowledge from the server

    def rfc2217_flow_server_ready(self):
        """\
        Check if server is ready to receive data. Block for some time when not.
        """
        # if self._remote_suspend_flow:
        #     wait---

    def get_modem_state(self):
        """\
        Get last modem state (cached value. If value is "old", request a new
        one. This cache helps that we don't issue too many requests when e.g. all
        status lines, one after the other is queried by the user (CTS, DSR etc.)
        """
        # Active modem state polling enabled? Is the value fresh enough?
        if self._poll_modem_state and self._modemstate_timeout.expired():
            if self.logger:
                self.logger.debug('polling modem state')
            # When it is older, request an update
            self.rfc2217_send_subnegotiation(NOTIFY_MODEMSTATE)
            timeout = Timeout(self._network_timeout)
            while not timeout.expired():
                time.sleep(0.05)    # Prevent 100% CPU load
                # When expiration time is updated, it means that there is a new value
                if not self._modemstate_timeout.expired():
                    break
            else:
                if self.logger:
                    self.logger.warning('poll for modem state failed')
            # Even when there is a timeout, do not generate an error just
            # return the last known value. This way we can support buggy
            # servers that do not respond to polls, but send automatic updates.
        if self._modemstate is not None:
            if self.logger:
                self.logger.debug('using cached modem state')
            return self._modemstate
        else:
            # Never received a notification from the server
            raise SerialException("remote sends no NOTIFY_MODEMSTATE")