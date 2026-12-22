from pymodbus.server import StartTcpServer
from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusSlaveContext,
    ModbusServerContext
)

store = ModbusSlaveContext(
    di=ModbusSequentialDataBlock(0, [0] * 100),
    co=ModbusSequentialDataBlock(0, [0] * 100),
    hr=ModbusSequentialDataBlock(0, [25, 25, 60, 1500, 12] + [0] * 95),
    ir=ModbusSequentialDataBlock(0, [0] * 100)
)

context = ModbusServerContext(
    slaves=store,
    single=True
)

print("NetGuard-RT Virtual PLC Started")
print("IP Address: 127.0.0.1")
print("Port: 1502")

StartTcpServer(
    context=context,
    address=("127.0.0.1", 1502)
)
