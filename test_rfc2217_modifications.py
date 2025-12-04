import serial.rfc2217
import logging

# 配置日志
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

# 测试RFC2217Connection类的初始化
logger.info("测试RFC2217Connection类的初始化")

# 创建RFC2217Connection实例
try:
    # 注意：这里只是测试初始化，不会实际连接到服务器
    ser = serial.rfc2217.Serial(
        port='rfc2217://localhost:2217',
        baudrate=9600,
        bytesize=8,
        parity='N',
        stopbits=1,
        timeout=1,
        connect_timeout=5,
        read_write_timeout=10,
        command_response_timeout=3,
        max_reconnect=3,
        reconnect_delay=1,
        reconnect_strategy='exponential',
        heartbeat=30,
        idle_timeout=300
    )
    logger.info("RFC2217Connection实例创建成功")
    logger.info(f"连接超时: {ser._connect_timeout}")
    logger.info(f"读写超时: {ser._read_write_timeout}")
    logger.info(f"命令响应超时: {ser._command_response_timeout}")
    logger.info(f"最大重连次数: {ser._max_reconnect}")
    logger.info(f"重连延迟: {ser._reconnect_delay}")
    logger.info(f"重连策略: {ser._reconnect_strategy}")
    logger.info(f"心跳间隔: {ser._heartbeat}")
    logger.info(f"空闲超时: {ser._idle_timeout}")
    
    # 测试from_url方法
    logger.info("\n测试from_url方法")
    url = 'rfc2217://localhost:2217?baudrate=115200&connect_timeout=10&read_write_timeout=20&command_response_timeout=5&max_reconnect=5&reconnect_delay=2&reconnect_strategy=fixed&heartbeat=60&idle_timeout=600'
    ser2 = serial.rfc2217.Serial.from_url(url)
    logger.info("from_url方法调用成功")
    logger.info(f"连接超时: {ser2._connect_timeout}")
    logger.info(f"读写超时: {ser2._read_write_timeout}")
    logger.info(f"命令响应超时: {ser2._command_response_timeout}")
    logger.info(f"最大重连次数: {ser2._max_reconnect}")
    logger.info(f"重连延迟: {ser2._reconnect_delay}")
    logger.info(f"重连策略: {ser2._reconnect_strategy}")
    logger.info(f"心跳间隔: {ser2._heartbeat}")
    logger.info(f"空闲超时: {ser2._idle_timeout}")
    
    logger.info("\n所有测试通过")
    
except Exception as e:
    logger.error(f"测试失败: {e}", exc_info=True)