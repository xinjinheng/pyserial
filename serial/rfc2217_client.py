#! python
#
# This module implements a RFC2217 compatible client with comprehensive
# exception handling and reconnection mechanism.
#
# This file is part of pySerial. https://github.com/pyserial/pyserial
# (C) 2024 Your Name <your.email@example.com>
#
# SPDX-License-Identifier:    BSD-3-Clause

from __future__ import absolute_import

import logging
import socket
import struct
import threading
import time
import random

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


# 自定义异常类
class RFC2217ConnectionError(SerialException):
    """RFC2217连接相关错误"""
    pass


class RFC2217TimeoutError(SerialException):
    """RFC2217超时错误"""
    pass


class RFC2217ReconnectionError(SerialException):
    """RFC2217重连错误"""
    pass


class RFC2217Client(SerialBase):
    """RFC2217客户端实现，包含完整的异常处理和重连机制"""

    # RFC2217命令定义
    COM_PORT_OPTION = b'\x2d'    # 0x2D = 45
    NOTIFY_MODEMSTATE = b'\x01'
    SERVER_SET_BAUDRATE = b'\x02'
    SERVER_SET_DATASIZE = b'\x03'
    SERVER_SET_PARITY = b'\x04'
    SERVER_SET_STOPSIZE = b'\x05'
    SERVER_SET_CONTROL = b'\x06'
    SERVER_PURGE_DATA = b'\x07'

    # RFC2217控制命令值
    SET_CONTROL_BREAK_ON = b'\x01'
    SET_CONTROL_BREAK_OFF = b'\x02'
    SET_CONTROL_DTR_ON = b'\x03'
    SET_CONTROL_DTR_OFF = b'\x04'
    SET_CONTROL_RTS_ON = b'\x05'
    SET_CONTROL_RTS_OFF = b'\x06'
    SET_CONTROL_USE_SW_FLOW_CONTROL = b'\x07'
    SET_CONTROL_USE_HW_FLOW_CONTROL = b'\x08'
    SET_CONTROL_USE_NO_FLOW_CONTROL = b'\x09'

    # RFC2217清空调制解调器数据
    PURGE_RECEIVE_BUFFER = b'\x01'
    PURGE_TRANSMIT_BUFFER = b'\x02'
    PURGE_BOTH_BUFFERS = b'\x03'

    # TELNET命令定义
    TELNET_IAC = b'\xff'         # 255
    TELNET_DONT = b'\xfe'         # 254
    TELNET_DO = b'\xfd'           # 253
    TELNET_WONT = b'\xfc'         # 252
    TELNET_WILL = b'\xfb'         # 251
    TELNET_SB = b'\xfa'           # 250
    TELNET_SE = b'\xf0'           # 240

    # TELNET选项定义
    TELNET_OPTION_BINARY = 0       # 8-bit data path
    TELNET_OPTION_RFC2217 = 45     # RFC2217 - Com Port Control

    def __init__(self, port=None, baudrate=9600, bytesize=8, parity='N',
                 stopbits=1, timeout=None, xonxoff=False, rtscts=False, dsrdtr=False,
                 write_timeout=None, inter_byte_timeout=None, exclusive=None,
                 connection_timeout=5, reconnection_strategy='exponential',
                 reconnection_max_attempts=10, reconnection_delay_min=1, reconnection_delay_max=60,
                 heartbeat_interval=30, idle_timeout=0, command_response_timeout=3,
                 **kwargs):
        """初始化RFC2217客户端

        Args:
            port: 端口名称，格式为rfc2217://host:port
            baudrate: 波特率
            bytesize: 数据位
            parity: 校验位
            stopbits: 停止位
            timeout: 读取超时
            xonxoff: XON/XOFF流控
            rtscts: RTS/CTS流控
            dsrdtr: DSR/DTR流控
            write_timeout: 写入超时
            inter_byte_timeout: 字节间超时
            exclusive: 独占访问
            connection_timeout: 连接超时
            reconnection_strategy: 重连策略，可选值：'exponential'（指数退避）、'fixed'（固定延迟）、'random'（随机延迟）
            reconnection_max_attempts: 最大重连次数
            reconnection_delay_min: 最小重连延迟
            reconnection_delay_max: 最大重连延迟
            heartbeat_interval: 心跳间隔（秒），0表示禁用心跳
            idle_timeout: 空闲超时（秒），0表示禁用空闲超时
            command_response_timeout: 命令响应超时（秒）
            **kwargs: 其他参数
        """
        super(RFC2217Client, self).__init__(port, baudrate, bytesize, parity,
                                                 stopbits, timeout, xonxoff, rtscts, dsrdtr,
                                                 write_timeout, inter_byte_timeout, exclusive, **kwargs)

        # 连接和重连参数
        self._connection_timeout = connection_timeout
        self._reconnection_strategy = reconnection_strategy
        self._reconnection_max_attempts = reconnection_max_attempts
        self._reconnection_delay_min = reconnection_delay_min
        self._reconnection_delay_max = reconnection_delay_max

        # 心跳和空闲超时参数
        self._heartbeat_interval = heartbeat_interval
        self._idle_timeout = idle_timeout
        self._command_response_timeout = command_response_timeout

        # 内部状态
        self._socket = None
        self._thread = None
        self._read_buffer = Queue.Queue()
        self._write_lock = threading.Lock()
        self._last_activity_time = time.time()
        self._heartbeat_thread = None
        self._idle_timer_thread = None
        self._is_reconnecting = False

        # 配置保存
        self._saved_config = {
            'baudrate': self.baudrate,
            'bytesize': self.bytesize,
            'parity': self.parity,
            'stopbits': self.stopbits,
            'xonxoff': self.xonxoff,
            'rtscts': self.rtscts,
            'dsrdtr': self.dsrdtr,
        }

    def open(self):
        """打开RFC2217连接"""
        if self.is_open:
            raise SerialException("Port is already open")

        if not self.port:
            raise SerialException("Port not set")

        # 解析URL
        try:
            url = urlparse.urlparse(self.port)
            if url.scheme != 'rfc2217':
                raise SerialException("Invalid URL scheme, expected 'rfc2217'")

            host = url.hostname
            port = url.port
            if not host or not port:
                raise SerialException("Invalid URL, missing host or port")

            # 解析查询参数
            query = urlparse.parse_qs(url.query)
            if 'logging' in query:
                logging.basicConfig(level=query['logging'][0].upper())

        except (ValueError, KeyError) as e:
            raise SerialException("Failed to parse URL: {}".format(e))

        # 建立连接
        try:
            self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._socket.settimeout(self._connection_timeout)
            self._socket.connect((host, port))
            self._socket.settimeout(None)

        except socket.error as e:
            raise RFC2217ConnectionError("Failed to connect to server: {}".format(e))

        # 初始化TELNET会话
        try:
            self._initialize_telnet_session()

        except (socket.error, SerialException) as e:
            self._socket.close()
            raise RFC2217ConnectionError("Failed to initialize TELNET session: {}".format(e))

        # 配置串口参数
        try:
            self._configure_port(self._saved_config)

        except (socket.error, SerialException) as e:
            self._socket.close()
            raise RFC2217ConnectionError("Failed to configure serial port: {}".format(e))

        # 启动读取线程
        self._thread = threading.Thread(target=self._reader_thread, name="RFC2217Reader")
        self._thread.daemon = True
        self._thread.start()

        # 启动心跳检测和空闲超时机制
        if self._heartbeat_interval > 0:
            self._start_heartbeat()
        if self._idle_timeout > 0:
            self._start_idle_timer()

        self.is_open = True

    def close(self):
        """关闭RFC2217连接"""
        if not self.is_open:
            return

        # 停止心跳和空闲定时器
        self._stop_heartbeat()
        self._stop_idle_timer()

        # 关闭读取线程
        if self._thread is not None:
            self._thread = None

        # 关闭socket连接
        if self._socket is not None:
            try:
                self._socket.shutdown(socket.SHUT_RDWR)
                self._socket.close()
            except socket.error:
                pass
            self._socket = None

        # 清空缓冲区
        self._read_buffer = Queue.Queue()

        self.is_open = False

    def read(self, size=1):
        """从串口读取数据"""
        if not self.is_open:
            raise PortNotOpenError()

        data = []
        timeout = Timeout(self._timeout)

        try:
            while len(data) < size:
                if self._thread is None or not self._thread.is_alive():
                    self._handle_connection_failure()

                buf = self._read_buffer.get(True, timeout.time_left())
                if buf is None:
                    return bytes(data)
                data += buf

                if timeout.expired():
                    break

            # 更新最后活动时间
            self._update_last_activity()

        except Queue.Empty:
            pass
        except (socket.error, SerialException) as e:
            self._handle_connection_failure()

        return bytes(data)

    def write(self, data):
        """向串口写入数据"""
        if not self.is_open:
            raise PortNotOpenError()

        with self._write_lock:
            try:
                # 设置写超时
                if self._write_timeout is not None:
                    self._socket.settimeout(self._write_timeout)

                self._socket.sendall(to_bytes(data).replace(self.TELNET_IAC, self.TELNET_IAC * 2))

                # 恢复原来的超时设置
                if self._write_timeout is not None:
                    self._socket.settimeout(None)

                # 更新最后活动时间
                self._update_last_activity()

            except socket.timeout:
                raise RFC2217TimeoutError("Write operation timed out")
            except socket.error as e:
                self._handle_connection_failure()
            except SerialException as e:
                self._handle_connection_failure()

        return len(data)

    def _initialize_telnet_session(self):
        """初始化TELNET会话"""
        # 发送IAC WILL BINARY来启用二进制传输
        self._send_telnet_command(self.TELNET_IAC + self.TELNET_WILL + bytes([self.TELNET_OPTION_BINARY]))

        # 发送IAC DO BINARY来确认二进制传输
        self._send_telnet_command(self.TELNET_IAC + self.TELNET_DO + bytes([self.TELNET_OPTION_BINARY]))

        # 发送IAC WILL RFC2217来启用RFC2217扩展
        self._send_telnet_command(self.TELNET_IAC + self.TELNET_WILL + bytes([self.TELNET_OPTION_RFC2217]))

        # 发送IAC DO RFC2217来确认RFC2217扩展
        self._send_telnet_command(self.TELNET_IAC + self.TELNET_DO + bytes([self.TELNET_OPTION_RFC2217]))

        # 等待服务器响应
        timeout = Timeout(self._command_response_timeout)
        while not timeout.expired():
            time.sleep(0.05)

    def _configure_port(self, config):
        """配置串口参数"""
        # 设置波特率
        if 'baudrate' in config:
            self._send_subnegotiation(self.SERVER_SET_BAUDRATE, struct.pack(b"!I", config['baudrate']))

        # 设置数据位
        if 'bytesize' in config:
            bytesize_map = {
                5: 0,
                6: 1,
                7: 2,
                8: 3,
            }
            if config['bytesize'] not in bytesize_map:
                raise SerialException("Invalid bytesize: {}".format(config['bytesize']))
            self._send_subnegotiation(self.SERVER_SET_DATASIZE, bytes([bytesize_map[config['bytesize']]]))

        # 设置校验位
        if 'parity' in config:
            parity_map = {
                'N': 0,
                'O': 1,
                'E': 2,
                'M': 3,
                'S': 4,
            }
            if config['parity'] not in parity_map:
                raise SerialException("Invalid parity: {}".format(config['parity']))
            self._send_subnegotiation(self.SERVER_SET_PARITY, bytes([parity_map[config['parity']]]))

        # 设置停止位
        if 'stopbits' in config:
            stopbits_map = {
                1: 0,
                1.5: 1,
                2: 2,
            }
            if config['stopbits'] not in stopbits_map:
                raise SerialException("Invalid stopbits: {}".format(config['stopbits']))
            self._send_subnegotiation(self.SERVER_SET_STOPSIZE, bytes([stopbits_map[config['stopbits']]]))

        # 设置流控
        if 'xonxoff' in config or 'rtscts' in config or 'dsrdtr' in config:
            if config.get('xonxoff', False):
                self._send_subnegotiation(self.SERVER_SET_CONTROL, self.SET_CONTROL_USE_SW_FLOW_CONTROL)
            elif config.get('rtscts', False):
                self._send_subnegotiation(self.SERVER_SET_CONTROL, self.SET_CONTROL_USE_HW_FLOW_CONTROL)
            else:
                self._send_subnegotiation(self.SERVER_SET_CONTROL, self.SET_CONTROL_USE_NO_FLOW_CONTROL)

    def _send_telnet_command(self, command):
        """发送TELNET命令"""
        if self._socket is not None:
            try:
                self._socket.sendall(command)
            except socket.error as e:
                raise SerialException("Failed to send TELNET command: {}".format(e))

    def _send_subnegotiation(self, option, value=b''):
        """发送RFC2217子协商命令"""
        value = value.replace(self.TELNET_IAC, self.TELNET_IAC * 2)
        command = self.TELNET_IAC + self.TELNET_SB + self.COM_PORT_OPTION + option + value + self.TELNET_IAC + self.TELNET_SE
        self._send_telnet_command(command)

    def _reader_thread(self):
        """读取线程"""
        try:
            while self._thread is not None:
                data = self._socket.recv(1024)
                if not data:
                    break

                # 处理TELNET命令
                self._handle_telnet_commands(data)

        except socket.error as e:
            logging.debug("Reader thread error: {}".format(e))
        finally:
            self._thread = None

    def _handle_telnet_commands(self, data):
        """处理TELNET命令"""
        idx = 0
        while idx < len(data):
            if data[idx] == ord(self.TELNET_IAC):
                # 处理IAC命令
                idx += 1
                if idx >= len(data):
                    break

                cmd = data[idx:idx+1]
                idx += 1

                if cmd in (self.TELNET_DO, self.TELNET_DONT, self.TELNET_WILL, self.TELNET_WONT):
                    # 处理选项命令
                    if idx >= len(data):
                        break
                    option = data[idx:idx+1]
                    idx += 1

                    # 忽略所有选项命令，我们已经设置了所需的选项

                elif cmd == self.TELNET_SB:
                    # 处理子协商命令
                    subnegotiation_data = []
                    idx += 1

                    while idx < len(data):
                        if data[idx] == ord(self.TELNET_IAC):
                            idx += 1
                            if idx >= len(data):
                                break

                            if data[idx:idx+1] == self.TELNET_SE:
                                idx += 1
                                break
                            else:
                                subnegotiation_data.append(data[idx])
                        else:
                            subnegotiation_data.append(data[idx])
                        idx += 1

                    # 处理RFC2217子协商数据
                    self._handle_rfc2217_subnegotiation(bytes(subnegotiation_data))

                elif cmd == self.TELNET_SE:
                    # 处理子协商结束命令
                    idx += 1

            else:
                # 普通数据，添加到读取缓冲区
                self._read_buffer.put([data[idx]])
                idx += 1

    def _handle_rfc2217_subnegotiation(self, data):
        """处理RFC2217子协商数据"""
        if not data:
            return

        # 第一个字节是选项代码
        option = data[0:1]
        value = data[1:]

        # 处理不同的选项
        if option == self.NOTIFY_MODEMSTATE:
            # 处理调制解调器状态通知
            self._handle_modem_state_notification(value)
        elif option == self.SERVER_SET_BAUDRATE:
            # 处理波特率设置响应
            pass
        elif option == self.SERVER_SET_DATASIZE:
            # 处理数据位设置响应
            pass
        elif option == self.SERVER_SET_PARITY:
            # 处理校验位设置响应
            pass
        elif option == self.SERVER_SET_STOPSIZE:
            # 处理停止位设置响应
            pass
        elif option == self.SERVER_SET_CONTROL:
            # 处理控制命令响应
            pass
        elif option == self.SERVER_PURGE_DATA:
            # 处理清空调制解调器数据响应
            pass

    def _handle_modem_state_notification(self, value):
        """处理调制解调器状态通知"""
        if len(value) >= 1:
            # 第一个字节是调制解调器状态
            modem_state = value[0]

            # 解析调制解调器状态
            self.cts = bool(modem_state & 0x01)
            self.dsr = bool(modem_state & 0x02)
            self.ri = bool(modem_state & 0x04)
            self.cd = bool(modem_state & 0x08)

    def _start_heartbeat(self):
        """启动心跳检测线程"""
        self._heartbeat_thread = threading.Thread(target=self._heartbeat_loop, name="RFC2217Heartbeat")
        self._heartbeat_thread.daemon = True
        self._heartbeat_thread.start()

    def _stop_heartbeat(self):
        """停止心跳检测线程"""
        self._heartbeat_thread = None

    def _heartbeat_loop(self):
        """心跳检测循环"""
        while self._heartbeat_thread is not None:
            try:
                # 发送NOP命令作为心跳
                self._send_subnegotiation(self.COM_PORT_OPTION, b'\x00')

            except (socket.error, SerialException) as e:
                logging.debug("Heartbeat error: {}".format(e))
                self._handle_connection_failure()

            # 等待心跳间隔
            time.sleep(self._heartbeat_interval)

    def _start_idle_timer(self):
        """启动空闲超时定时器线程"""
        self._idle_timer_thread = threading.Thread(target=self._idle_timer_loop, name="RFC2217IdleTimer")
        self._idle_timer_thread.daemon = True
        self._idle_timer_thread.start()

    def _stop_idle_timer(self):
        """停止空闲超时定时器线程"""
        self._idle_timer_thread = None

    def _idle_timer_loop(self):
        """空闲超时定时器循环"""
        while self._idle_timer_thread is not None:
            # 检查空闲超时
            current_time = time.time()
            if current_time - self._last_activity_time >= self._idle_timeout:
                logging.debug("Idle timeout reached")
                self._handle_connection_failure()

            # 等待1秒后再次检查
            time.sleep(1)

    def _update_last_activity_time(self):
        """更新最后活动时间"""
        self._last_activity_time = time.time()

    def _handle_connection_failure(self):
        """处理连接失败"""
        logging.debug("Connection failure detected")

        # 避免重复重连
        if self._is_reconnecting:
            return

        self._is_reconnecting = True

        try:
            # 尝试重连
            self._reconnect()

        except RFC2217ReconnectionError as e:
            logging.error("Failed to reconnect: {}".format(e))

        finally:
            self._is_reconnecting = False

    def _reconnect(self):
        """尝试重连到服务器"""
        logging.debug("Attempting to reconnect")

        # 保存当前配置
        saved_config = self._saved_config

        # 关闭当前连接
        self.close()

        # 尝试重连
        for attempt in range(self._reconnection_max_attempts):
            try:
                logging.debug("Reconnection attempt {}".format(attempt + 1))

                # 打开新连接
                self.open()

                # 恢复配置
                self._configure_port(saved_config)

                logging.debug("Reconnection successful")
                return

            except (socket.error, SerialException, RFC2217ConnectionError) as e:
                logging.debug("Reconnection attempt {} failed: {}".format(attempt + 1, e))

            # 计算重连延迟
            delay = self._calculate_reconnection_delay(attempt)
            logging.debug("Waiting {} seconds before next reconnection attempt".format(delay))
            time.sleep(delay)

        # 所有重连尝试都失败了
        raise RFC2217ReconnectionError("All reconnection attempts failed")

    def _calculate_reconnection_delay(self, attempt):
        """计算重连延迟"""
        if self._reconnection_strategy == 'exponential':
            # 指数退避：delay = min(delay_min * 2^attempt, delay_max)
            delay = self._reconnection_delay_min * (2 ** attempt)
            return min(delay, self._reconnection_delay_max)
        elif self._reconnection_strategy == 'fixed':
            # 固定延迟
            return self._reconnection_delay_min
        elif self._reconnection_strategy == 'random':
            # 随机延迟
            return random.uniform(self._reconnection_delay_min, self._reconnection_delay_max)
        else:
            raise SerialException("Invalid reconnection strategy: {}".format(self._reconnection_strategy))

    @classmethod
    def from_url(cls, url):
        """从URL创建RFC2217客户端实例"""
        # 解析URL
        parsed_url = urlparse.urlparse(url)
        query = urlparse.parse_qs(parsed_url.query)

        # 提取参数
        kwargs = {}

        if 'baudrate' in query:
            kwargs['baudrate'] = int(query['baudrate'][0])

        if 'bytesize' in query:
            bytesize_map = {
                '5': 5,
                '6': 6,
                '7': 7,
                '8': 8,
            }
            if query['bytesize'][0] not in bytesize_map:
                raise SerialException("Invalid bytesize: {}".format(query['bytesize'][0]))
            kwargs['bytesize'] = bytesize_map[query['bytesize'][0]]

        if 'parity' in query:
            parity = query['parity'][0].upper()
            if parity not in ('N', 'O', 'E', 'M', 'S'):
                raise SerialException("Invalid parity: {}".format(query['parity'][0]))
            kwargs['parity'] = parity

        if 'stopbits' in query:
            stopbits_map = {
                '1': 1,
                '1.5': 1.5,
                '2': 2,
            }
            if query['stopbits'][0] not in stopbits_map:
                raise SerialException("Invalid stopbits: {}".format(query['stopbits'][0]))
            kwargs['stopbits'] = stopbits_map[query['stopbits'][0]]

        if 'timeout' in query:
            kwargs['timeout'] = float(query['timeout'][0])

        if 'write_timeout' in query:
            kwargs['write_timeout'] = float(query['write_timeout'][0])

        if 'xonxoff' in query:
            kwargs['xonxoff'] = query['xonxoff'][0].lower() == 'true'

        if 'rtscts' in query:
            kwargs['rtscts'] = query['rtscts'][0].lower() == 'true'

        if 'dsrdtr' in query:
            kwargs['dsrdtr'] = query['dsrdtr'][0].lower() == 'true'

        if 'connection_timeout' in query:
            kwargs['connection_timeout'] = float(query['connection_timeout'][0])

        if 'reconnection_strategy' in query:
            kwargs['reconnection_strategy'] = query['reconnection_strategy'][0]

        if 'reconnection_max_attempts' in query:
            kwargs['reconnection_max_attempts'] = int(query['reconnection_max_attempts'][0])

        if 'reconnection_delay_min' in query:
            kwargs['reconnection_delay_min'] = float(query['reconnection_delay_min'][0])

        if 'reconnection_delay_max' in query:
            kwargs['reconnection_delay_max'] = float(query['reconnection_delay_max'][0])

        if 'heartbeat_interval' in query:
            kwargs['heartbeat_interval'] = float(query['heartbeat_interval'][0])

        if 'idle_timeout' in query:
            kwargs['idle_timeout'] = float(query['idle_timeout'][0])

        if 'command_response_timeout' in query:
            kwargs['command_response_timeout'] = float(query['command_response_timeout'][0])

        # 创建客户端实例
        return cls(port=url, **kwargs)


# 注册URL处理程序
serial.protocol_handler_packages.append('serial.urlhandler')


if __name__ == '__main__':
    # 示例用法
    import sys

    if len(sys.argv) < 2:
        print("Usage: python rfc2217_client.py rfc2217://host:port")
        sys.exit(1)

    url = sys.argv[1]

    try:
        # 创建RFC2217客户端实例
        ser = RFC2217Client.from_url(url)

        # 打开连接
        ser.open()

        print("Connected to RFC2217 server")

        # 读取和写入数据
        while True:
            # 读取数据
            data = ser.read()
            if data:
                print("Received:", data)

            # 写入数据
            ser.write(b'Hello, World!')
            time.sleep(1)

    except SerialException as e:
        print("Error:", e)
        sys.exit(1)
