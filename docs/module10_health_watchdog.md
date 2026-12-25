# Module 10 - FreeRTOS System Health, Heartbeat and Watchdog

## Objective
Monitor the health of the embedded supervisor and recognize when the Linux application stops sending heartbeat messages.

## Source files
- [STM32 firmware](../firmware/NetGuard-RT_Firmware/Core/Src/main.c)
- [heartbeat_test.c](../linux_engine/heartbeat_test.c)

## Implementation
- Added a health monitoring task.
- Maintained atomic task heartbeat timestamps for the UART, security and LED tasks.
- Checked task heartbeats against a 3-second timeout every 1 second.
- Implemented a Linux heartbeat test transmitting HB followed by newline every second.
- Classified the Linux link using a 5-second heartbeat timeout.
- Refreshed the independent watchdog (IWDG) only when monitored firmware tasks were healthy.
- Added UART receive/rearm errors, dropped bytes, dropped events, LED drops, uptime and reset-cause diagnostics.
- Tested watchdog recovery using a controlled firmware fault-injection option, then disabled fault injection for normal operation.

## Important concepts
Task liveness, atomic shared variables, timeout monitoring, independent watchdog, fault injection, reset reason and communication health.

## Build the Linux heartbeat test
```bash
cd linux_engine
gcc -Wall -Wextra heartbeat_test.c serial.c -o heartbeat_test
./heartbeat_test
```

## Verified results
- STM32 reported Linux Link CONNECTED while heartbeat messages arrived.
- Link became DISCONNECTED after heartbeat stopped.
- System health reports showed all monitored tasks healthy during normal operation.
- Watchdog Reset: YES was observed after the controlled fault-injection test.
- UART, rearm and drop counters returned to zero in a reported normal post-reset test.

## Limitations
Linux disconnection is reported separately from firmware task health. The watchdog resets the STM32, not the Linux host. Full long-duration fault coverage and hardware performance measurements remain pending.

## Status
Completed in bench testing.

## Experimental results and validation

### Heartbeat, health supervision and watchdog recovery

**Recorded STM32 UART output — 22 December 2026.** Excerpts from separate tests.

Heartbeat received:

```text
UART Task     : OK
Security Task : OK
LED Task      : OK
Linux Link    : CONNECTED
System Tasks  : HEALTHY
```

Normal post-reset report:

```text
===== SYSTEM HEALTH =====
Uptime        : 5105 ms
UART Task     : OK
Security Task : OK
LED Task      : OK
Linux Link    : DISCONNECTED
System Tasks  : HEALTHY
Dropped Bytes : 0
UART Errors   : 0
Rearm Errors  : 0
Dropped Events: 0
LED Drops     : 0
Watchdog Reset: NO
IWDG Refresh  : 5
```

Controlled fault-injection recovery report:

```text
===== SYSTEM HEALTH =====
Uptime        : 111809 ms
UART Task     : OK
Security Task : OK
LED Task      : OK
Linux Link    : DISCONNECTED
System Tasks  : HEALTHY
Dropped Bytes : 0
UART Errors   : 0
Rearm Errors  : 0
Dropped Events: 0
LED Drops     : 0
Watchdog Reset: YES
IWDG Refresh  : 109
```

**Observation:** The Linux heartbeat state changed when communication stopped, independently of local firmware health. The recorded watchdog reset flag confirms a controlled recovery test; it does not establish full fault coverage.
