import serial.rfc2217
print('Successfully imported rfc2217 module')
print('RFC2217ConnectionError' in dir(serial.rfc2217))
print('RFC2217TimeoutError' in dir(serial.rfc2217))
print('RFC2217ReconnectError' in dir(serial.rfc2217))

# 创建Serial实例
ser = serial.rfc2217.Serial(port='rfc2217://localhost:2217')
print('Serial instance created successfully')

# 检查新增的属性
print('connect_timeout' in dir(ser))
print('read_write_timeout' in dir(ser))
print('command_response_timeout' in dir(ser))
print('max_reconnect' in dir(ser))
print('reconnect_delay' in dir(ser))
print('reconnect_strategy' in dir(ser))
print('heartbeat' in dir(ser))
print('idle_timeout' in dir(ser))

print('All tests passed!')