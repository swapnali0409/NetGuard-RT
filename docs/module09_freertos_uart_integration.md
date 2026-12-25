# Module 9 - STM32 FreeRTOS Security Supervisor and UART Integration

## Objective
Connect the Linux IDS/IPS engine to an independent microcontroller that receives and processes security events using FreeRTOS.

## Hardware and software
- STM32 NUCLEO-F446RE, STM32CubeIDE, STM32 HAL.
- FreeRTOS through CMSIS-RTOS2.
- USART2 via ST-LINK virtual COM port, 115200 baud, 8 data bits, no parity, one stop bit.
- Ubuntu VirtualBox USB passthrough and Linux serial device `/dev/ttyACM0`.

## Source files
- [STM32 firmware](../firmware/NetGuard-RT_Firmware/Core/Src/main.c)
- [serial.c](../linux_engine/serial.c)
- [serial.h](../linux_engine/serial.h)
- [integrated_engine.c](../linux_engine/integrated_engine.c)
- [integrated_dynamic_test.c](../linux_engine/integrated_dynamic_test.c)

## Implementation
- Brought up tasks, LED indication and queues.
- Implemented interrupt-driven UART reception and a byte queue.
- Parsed newline-terminated security event messages with event code and actual source IP (rather than hardcoded addresses).
- Transferred decoded events to the security task; associated event type and severity with the received message.
- Triggered LED alerts and UART event reports.
- Added IP validation, partial-write handling and bounded message buffers.

## Data flow
```text
Linux IDS/IPS -> serial.c -> UART -> RX interrupt
                                  -> byte queue -> UART task
                                  -> event queue -> security task
                                  -> alert queue -> LED task
```

## Important commands
`lsusb`, `ls /dev/ttyACM*`, `groups`, `stty`, `cat /dev/ttyACM0` and `gcc` with the serial module.

## Verified results
Dynamic integration testing produced STM32 reports for suspicious TCP flags, ICMP flood and port scan, each with the correct source IP, severity and uptime-based event timestamp. LED output was also observed.

## Limitations
The UART link is a local, experimental transport without cryptographic authentication. The supervisor is not an independent network packet detector.

## Status
Completed; health and watchdog supervision added in Module 10.
