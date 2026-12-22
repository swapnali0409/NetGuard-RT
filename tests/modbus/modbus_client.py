from pymodbus.client import ModbusTcpClient

client = ModbusTcpClient("127.0.0.1", port=1502)

if client.connect():
    print("Connected to Virtual PLC")

    result = client.read_holding_registers(
        address=0,
        count=4,
        slave=1
    )

    if not result.isError():
        values = result.registers

        print("Temperature:", values[0], "C")
        print("Humidity:", values[1], "%")
        print("Motor Speed:", values[2], "RPM")
        print("Current:", values[3], "mA")
    else:
        print("Modbus Read Error:", result)

    client.close()
else:
    print("Connection Failed")
