# Module 11 - Modbus TCP Industrial Protocol Security

## Objective
Extend NetGuard-RT beyond network-header inspection to recognize industrial application-layer communication and enforce an educational read-only monitoring policy.

## Source files
- [Virtual PLC server](../tests/modbus/modbus_server.py)
- [Modbus client](../tests/modbus/modbus_client.py)
- [modbus.c](../linux_engine/modbus.c)
- [modbus_security.c](../linux_engine/modbus_security.c)
- [modbus_capture.c](../linux_engine/modbus_capture.c)
- [modbus_engine.c](../linux_engine/modbus_engine.c)
- [modbus_integration_test.c](../linux_engine/modbus_integration_test.c)

## Implementation
- Created a virtual PLC and client using Python/PyModbus on 127.0.0.1:1502.
- Captured normal TCP Modbus requests and replies using tcpdump and libpcap.
- Parsed the MBAP header (transaction ID, protocol ID, length, unit ID) and function code.
- Decoded read holding register requests and response values.
- Allowed read function codes 0x01–0x04 in the local demo policy; flagged selected write functions and other out-of-policy codes.
- Integrated policy violations with security logging, simulated prevention and event code 5 for STM32 notification.

## Test workflow
Start the virtual PLC and client in separate terminals using the existing Python environment. Capture the local traffic using the filter:
```bash
sudo tcpdump -i lo -nn -X -c 2 'tcp port 1502 and (tcp[13] & 8 != 0)'
```

To build the historical integrated engine:
```bash
cd linux_engine
gcc -Wall -Wextra modbus_engine.c modbus.c modbus_security.c firewall.c serial.c -o modbus_engine -lpcap -pthread
```

## Verified results
- Virtual PLC read returned temperature 25 C, humidity 60%, motor speed 1500 RPM and current 12 mA.
- Normal read function 0x03 was accepted.
- Synthetic write function 0x06 triggered a policy alert, simulated blocking and a timestamped HIGH-severity STM32 notification carrying the source IP.
- Security and prevention logs recorded the violation.

## Limitations
The read-only policy is project-specific; legitimate industrial systems may require writes. The parser is not a full TCP stream reassembly engine. Detection occurs after capture and does not guarantee that a write is prevented. No physical PLC or production network was used.

## Status
Completed in virtual PLC and STM32 bench tests.

## Experimental results and validation

### Virtual PLC and Modbus security integration

**Recorded terminal output — 22 December 2026.**

```text
Connected to Virtual PLC
Temperature: 25 C
Humidity: 60 %
Motor Speed: 1500 RPM
Current: 12 mA
```

Selected lines from the normal read and synthetic policy-violation tests:

```text
Function Code: 0x03
Operation: Read Holding Registers
Start Address: 0
Register Quantity: 4
[SECURITY] Allowed Read Operation

Function Code: 0x06
[ALERT] Unauthorized Modbus Write Request
[ALERT] Function Code: 0x06
[UART] Event 5 sent to STM32
[IPS] Simulated block: 10.10.10.25
```

Actual STM32 serial response:

```text
===== SECURITY EVENT =====
Attack Type : Modbus Policy Violation
Severity    : HIGH
Source IP   : 10.10.10.25
Timestamp   : 1078540 ms
```

**Observation:** A virtual PLC read was decoded and allowed; the synthetic write was flagged, logged and reported to the STM32. The block action was simulated. No physical PLC command was executed or proven to be prevented.
