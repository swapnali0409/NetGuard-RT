# Module 22 - Final System Integration and Validation

## 1. Objective

Integrate and validate the Linux security engine, virtual
industrial PLC, STM32 FreeRTOS firmware, Linux kernel event
driver, systemd deployment and real-time monitoring dashboard.

## 2. System Architecture

Virtual Modbus PLC and client
    |
    v
Linux packet capture and protocol analysis
    |
    v
IDS and IPS policy engine
    |
    +-- Security and prevention logs
    +-- Linux kernel event FIFO
    +-- UART security notifications
    |       |
    |       v
    |   STM32 FreeRTOS security and health tasks
    |
    +-- Linux performance telemetry
            |
            v
       Flask monitoring dashboard

STM32 health telemetry is collected separately through UART
and displayed by the dashboard.

## 3. Test Environment

- Ubuntu Linux running in VirtualBox
- Linux kernel 6.17.0-20-generic
- systemd version 255
- STM32 NUCLEO-F446RE
- FreeRTOS firmware
- UART communication at 115200 baud
- Virtual Modbus TCP PLC on 127.0.0.1:1502
- Dashboard on 127.0.0.1:5000
- Kernel event device: /dev/netguard_events
- STM32 serial device: /dev/ttyACM0

## 4. Optional Hardware Deployment Profiles

The default Module 21 service configuration supports
Linux-only operation.

Module 22 adds optional deployment profiles:

- deploy/netguard-stm32.env
- deploy/netguard-stm32.conf
- deploy/netguard-kernel.env
- deploy/netguard-kernel.conf

The STM32 profile enables UART communication and automatic
Linux heartbeat transmission.

The kernel profile enables security event publishing to
the custom kernel FIFO device.

The service continues to run under the dedicated netguard
account with CAP_NET_RAW rather than full root privileges.

Hardware access is configured through systemd device rules
and appropriate device permissions.

## 5. End-to-End Security Event Validation

A Modbus holding-register read targeting address 4 was
issued against the local virtual PLC.

The request violated the configured NetGuard-RT register
access policy.

Observed Linux engine output:

    [ALERT] Unauthorized register access
    [UART] Event 5 sent to STM32
    [KERNEL] Security event queued
    [IPS] Protected IP: 127.0.0.1

Observed kernel FIFO record:

    [ALERT] Modbus Policy Violation | Source: 127.0.0.1

Observed STM32 security event:

    Attack Type : Modbus Policy Violation
    Severity    : HIGH
    Source IP   : 127.0.0.1

The event was successfully detected, logged and delivered
to both the STM32 firmware and Linux kernel driver.

Loopback protection prevented blocking the local test
environment.

## 6. STM32 Event Trace

The telemetry collector supports optional security event
tracing through:

    NETGUARD_STM32_EVENT_TRACE=1

This permits verification of actual STM32 event reception
without opening a competing serial reader.

Normal health telemetry collection remains available.

## 7. Integrated Fault Recovery

### 7.1 Linux Service Shutdown

Observed:

- Linux engine: stopped
- STM32 telemetry: live
- Linux Link: DISCONNECTED
- System Tasks: HEALTHY
- Watchdog Reset: NO

Result: PASS

### 7.2 Linux Service Restart

Observed:

- Linux engine: live
- STM32 telemetry: live
- Linux Link: CONNECTED
- System Tasks: HEALTHY
- Watchdog Reset: NO
- UART Errors: 9
- Retained security alerts: 4

Communication recovered without manually resetting STM32.

Result: PASS

### 7.3 Physical STM32 Disconnection

The STM32 USB cable was disconnected.

Observed:

- Serial device unavailable
- Linux engine: live
- STM32 telemetry: stale
- Telemetry age: 43 seconds

Linux security monitoring continued during hardware loss.

Result: PASS

### 7.4 Automatic Hardware Reconnection

The STM32 USB cable was reconnected without restarting
the Linux service or telemetry collector.

Observed:

- Serial device: /dev/ttyACM0
- Linux engine: live
- STM32 telemetry: live
- Telemetry age: 0.2 seconds
- Linux Link: CONNECTED
- System Tasks: HEALTHY
- UART Task: OK
- Security Task: OK
- LED Task: OK
- Dropped Bytes: 0
- Dropped Events: 0
- Rearm Errors: 0
- LED Drops: 0
- UART Errors: 0
- Watchdog Reset: NO
- IWDG Refresh: 29
- Uptime: 29729 ms

The board restarted following USB power reconnection and
communication recovered automatically.

Result: PASS

## 8. Final Regression Results

| Test suite | Passed | Failed |
|---|---:|---:|
| Modbus validation | 10 | 0 |
| Advanced Modbus policy | 7 | 0 |
| Modbus device validation | 5 | 0 |
| Modbus rate monitoring | 9 | 0 |
| Modbus frame validation | 10 | 0 |
| Modular smoke test | 5 | 0 |
| Advanced Modbus integration | 10 | 0 |
| Packet parser boundary tests | 18 | 0 |
| Dashboard log tests | 2 | 0 |
| Total | 76 | 0 |

Regression commands:

    cd linux_engine
    bash tests/run_security_regression.sh

    cd ../dashboard
    python -m unittest discover -s tests -v

All eight Linux regression suites and both dashboard tests
passed successfully.

## 9. Limitations

- Validation was performed in a controlled local testbench.
- The virtual PLC is not a physical industrial PLC.
- The monitoring interface is read-only.
- Loopback policy violations demonstrate detection, not actual
  prevention of industrial network traffic.
- Kernel FIFO records are volatile.
- UART recovery was validated with the same serial device path.
- Watchdog fault-injection recovery was validated in Module 18;
  that firmware fault injection was not repeated in Module 22.
- Full-system hard real-time guarantees and production industrial
  security certification have not been established.

## 10. Conclusion

Module 22 successfully validates the integrated NetGuard-RT
prototype across Linux user space, Linux kernel space,
STM32 FreeRTOS firmware and the monitoring dashboard.

The system demonstrates network security event detection,
industrial protocol policy validation, hardware notification,
live telemetry, fault isolation and automatic communication
recovery.

All 22 planned development modules have now been implemented
and evaluated within the documented laboratory scope.

Validation date: 30 December 2026.
