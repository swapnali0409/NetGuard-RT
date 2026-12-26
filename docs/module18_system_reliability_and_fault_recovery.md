# Module 18 — System Reliability and Fault Recovery

**Project:** NetGuard-RT  
**Platform:** Ubuntu Linux (VirtualBox), STM32 NUCLEO-F446RE, FreeRTOS  
**Development branch:** `phase2/modular-architecture`  
**Validation date:** 26 December 2026

## 1. Objective

Extend the hybrid industrial security monitoring prototype with automatic host-to-controller heartbeat messages, loss-of-communication detection, serial reconnection, task supervision, watchdog recovery and live health telemetry. Preserve the existing Linux security engine, Modbus policy checks and STM32 event notification path.

This module improves fault observability and recovery in a controlled laboratory setup. It is not a safety-certified or production-grade high-availability implementation.

## 2. Architecture

```text
Virtual PLC (127.0.0.1:1502)
          |
          v
Linux capture / IDS / Modbus policy engine
          |                             |
          | security and IPS logs       | serialized UART TX
          |                             | HB / security event frames
          v                             v
Flask dashboard               ST-LINK VCP / USART2
          ^                             |
          |                             v
Atomic health snapshot     STM32 UART RX interrupt + queue
          ^                             |
          |                             v
Python serial collector    UARTTask / SecurityTask / LEDTask
          ^                             |
          |                             v
          +--- STM32 health reports --- HealthTask / IWDG
```

The dashboard distinguishes freshness of the received STM32 report from the Linux link status reported by firmware. The heartbeat describes recent reception of host messages, not independently proven capture-thread health.

## 3. Existing STM32 health supervision

The firmware already provides UART, security, LED and health tasks. The UART receive-complete callback queues a received byte and rearms interrupt reception. On queue failure or receive/rearm error, the firmware updates its diagnostic counters. The UART task assembles newline-terminated messages and checks the format.

| Firmware setting | Value |
|---|---:|
| Task heartbeat timeout | 3000 ms |
| Health task interval (configured delay) | 1000 ms |
| Linux heartbeat timeout | 5000 ms |
| UART baud rate | 115200 |
| FreeRTOS tick frequency | 1000 Hz |
| FreeRTOS heap configured size | 15360 bytes |
| IWDG prescaler | 64 |
| IWDG reload | 2499 |

UARTTask, SecurityTask and LEDTask publish their latest execution timestamps and started indicators. HealthTask checks these values; system health is the conjunction of all three task health results. It refreshes the independent watchdog (IWDG) only when the supervised tasks are healthy. Loss of the Linux heartbeat is monitored separately and does not by itself stop watchdog refresh. The watchdog reset flag is read at startup and included in telemetry.

The watchdog timeout depends on the actual oscillator frequency; no measured reset deadline is claimed here.

## 4. Linux heartbeat and notification transport

### 4.1 Protocol

| Frame | Meaning |
|---|---|
| `HB\n` | Host heartbeat |
| `5,127.0.0.1\n` | Example Modbus security alert in the loopback testbench |

The STM32 accepts the heartbeat as a complete valid line and records its reception timestamp. A heartbeat does not generate a security event. Security messages retain their existing event code and IPv4 address format.

### 4.2 Linux changes

- `linux_engine/include/serial.h` and `linux_engine/src/serial.c`: introduce heartbeat transmission and share framed write handling, including partial writes and interruptions by signals.
- `linux_engine/include/notification.h` and `linux_engine/src/notification.c`: add notification lifecycle functions, an optional heartbeat worker and a mutex protecting the engine's serial writes and descriptor access.
- `linux_engine/src/main.c`: start and stop the notification subsystem with the engine lifecycle.

The heartbeat is enabled with `NETGUARD_HEARTBEAT=1`. The worker sends a heartbeat at approximately one-second intervals. The notification transport retains an open serial descriptor and closes it on transmission failure so a later send can reopen the device. The TX mutex prevents different engine threads from interleaving heartbeat and event frames.

This serialization applies within the engine process, not to unrelated applications which might open the same serial port. The Python collector is the intended telemetry reader; do not run a separate serial terminal or raw serial reader alongside it.

### 4.3 Linux link state

The firmware records received heartbeat timestamps and reports:

- `CONNECTED`: at least one heartbeat was received and its age is inside the configured five-second timeout.
- `DISCONNECTED`: no valid heartbeat has been received or the heartbeat has expired.

The transition is reported on the next health report; actual observation time includes task scheduling and dashboard polling.

## 5. Telemetry collector and automatic recovery

`dashboard/stm32_health.py` reads STM32 health report blocks from `/dev/ttyACM0`. The collector configures the serial interface, accepts a report only after all expected fields are present, and writes the snapshot to `dashboard/runtime/stm32_health.json` using an atomic replacement.

The snapshot includes the Linux boot ID and monotonic reception time. The API reports live data for a snapshot age of up to five seconds, stale data for an older snapshot, and unavailable data when no valid snapshot can be loaded.

Module 18 extends the collector with a retry loop around serial sessions:

1. Open and configure the serial device.
2. Read and parse complete health reports.
3. If serial reception fails, or no complete report arrives for more than ten seconds, close the current session.
4. Wait approximately two seconds and retry opening the device.
5. Resume snapshot updates when complete reports arrive again.

The engine and collector recover independently. A stale dashboard can retain the last known values, including a previous CONNECTED or HEALTHY state; those values must not be interpreted as current until telemetry is live.

## 6. Reproduction procedure

Run the following in separate terminals from the project repository. Keep the test restricted to the local virtual PLC and the attached development board.

### Terminal 1 — Dashboard API and web interface

```bash
cd ~/NetGuard-RT/dashboard
source ~/netguard_dashboard_env/bin/activate
python app.py
```

Open `http://127.0.0.1:5000` in the VM browser. This Flask development server is for local testing.

### Terminal 2 — STM32 telemetry collector

```bash
cd ~/NetGuard-RT/dashboard
source ~/netguard_dashboard_env/bin/activate
python stm32_health.py
```

Check that the collector receives complete reports and that the dashboard shows live hardware telemetry.

### Terminal 3 — Security engine with automatic heartbeat

```bash
cd ~/NetGuard-RT/linux_engine
make
sudo env NETGUARD_HEARTBEAT=1 NETGUARD_KERNEL_EVENTS=0 \
    stdbuf -oL -eL ./build/netguard "tcp port 1502"
```

The filter is limited to local Modbus traffic. Kernel FIFO publication is disabled for this test configuration; the Module 14 FIFO integration is separate. The engine should report heartbeat transmission and packet capture activity.

### Terminal 4 — Virtual PLC

```bash
cd ~/NetGuard-RT/tests/modbus
source ~/modbus_env/bin/activate
python modbus_server.py
```

### Terminal 5 — API verification

```bash
curl -fsS http://127.0.0.1:5000/api/dashboard | python3 -c \
'import json,sys; print(json.dumps(json.load(sys.stdin)["stm32"],indent=4))'
```

To verify normal industrial traffic, execute the existing local Modbus client from the Modbus virtual environment. For a controlled policy violation, use the established Module 16/17 local register-policy test: read one holding register at address 4, Unit ID 1, on 127.0.0.1 port 1502. This operation is outside NetGuard-RT's allowed register range (0–3), but does not write to a PLC. A successful PLC response is compatible with passive policy detection; loopback is protected from blocking.

## 7. Hardware validation

### 7.1 Heartbeat loss and restoration

The existing firmware heartbeat parser was first tested independently with periodic valid heartbeat frames.

Observed terminal sequence:

| Time (VM local time) | Telemetry | Firmware Linux link | UART errors |
|---|---|---|---:|
| 20:06:02 | Live | DISCONNECTED | 29 |
| 20:06:03–20:06:16 | Live | CONNECTED | 29 |
| 20:06:17 onward | Live | DISCONNECTED | 29 |

The serial connection continued delivering health reports after heartbeats stopped. This validates the distinction between a live telemetry channel and a missing host heartbeat. The error count remained constant during the recorded interval.

### 7.2 Automatic heartbeat and alert monitoring

After recompiling the engine with the heartbeat worker, runtime logs showed successful heartbeat transmissions. The dashboard reported live STM32 health, CONNECTED Linux link, and healthy tasks.

A local out-of-policy read was then processed while automatic heartbeat transmission was enabled.

| Metric | Observed result |
|---|---|
| Dashboard security records | 49 → 50 |
| STM32 telemetry | Live |
| Linux link | CONNECTED |
| All supervised tasks | Healthy |
| Dropped bytes/events | 0 / 0 |
| UART errors | 29 |

This verifies concurrent policy detection and continued heartbeat reception. A specific STM32 event receipt for this run was not captured in the supplied evidence; earlier Module 16 testing established the separate event-delivery path. No actual prevention of the loopback request is claimed.

### 7.3 Serial disconnect and reconnect

In the laboratory VM, the ST-LINK USB device was detached from and reattached to the guest. The Linux engine reported serial open failures while the device node was absent. The dashboard transitioned to stale and subsequently returned to live telemetry.

After adding automatic collector retries, the detach/reattach test was repeated. The observed stale-to-live transition and automatic resumption of the Linux link were confirmed during testing. The test covers loss and restoration of the guest serial transport, not every possible STM32 UART hardware error or all process-failure conditions.

### 7.4 Intentional task fault and watchdog recovery

On the standalone development board, a temporary test firmware was compiled and flashed with:

```c
#define FAULT_INJECTION_TEST 1U
#define FAULT_INJECTION_TIME_MS 90000U
```

The existing LEDTask fault hook suspends the LED task after the configured uptime threshold, provided a watchdog reset has not already been detected for the current boot. The intended sequence is:

```text
LEDTask suspended
    -> its heartbeat stops updating
    -> HealthTask detects unhealthy task
    -> watchdog refresh is withheld
    -> IWDG resets controller
    -> supervised tasks restart
```

After restarting the telemetry collector, the live API report contained:

| Field | Observed value |
|---|---|
| Telemetry age | 0.4 s |
| Telemetry status | live |
| Watchdog Reset | YES |
| Uptime | 159005 ms |
| IWDG Refresh | 155 |
| LED Task | OK |
| Security Task | OK |
| UART Task | OK |
| System Tasks | HEALTHY |
| Linux Link | CONNECTED |
| UART Errors / Rearm Errors | 0 / 0 |
| Dropped Bytes / Dropped Events / LED Drops | 0 / 0 / 0 |

The reported watchdog reset and resumed healthy operation support successful watchdog recovery. The intermediate LED FAULT report and exact time from task failure to reset were not captured because the collector was not running at that point. The sequence above describes the designed mechanism, not a timestamped trace of every transition.

### 7.5 Restoration of normal firmware

The standalone board was returned to its normal configuration, rebuilt and reflashed:

```c
#define FAULT_INJECTION_TEST 0U
#define FAULT_INJECTION_TIME_MS 20000U
```

The source definitions were checked from the shared firmware directory. The final live API report was:

| Field | Observed value |
|---|---|
| Telemetry status | live |
| Report age | 0.2 s |
| Uptime | 91289 ms |
| IWDG Refresh | 89 |
| Watchdog Reset | NO |
| Linux Link | CONNECTED |
| UART Task / Security Task / LED Task | OK / OK / OK |
| System Tasks | HEALTHY |
| UART Errors / Rearm Errors | 0 / 0 |
| Dropped Bytes / Dropped Events / LED Drops | 0 / 0 / 0 |

The zero diagnostic counters describe this boot only; they do not erase the earlier observed UART error history. The final report confirms normal operation after restoring the test flag. No intentional fault-injection setting is included in the Module 18 source changes.

## 8. Change summary

| Repository path | Change |
|---|---|
| `dashboard/stm32_health.py` | Serial timeout detection and retry loop |
| `linux_engine/include/notification.h` | Notification lifecycle interface |
| `linux_engine/include/serial.h` | Heartbeat interface |
| `linux_engine/src/main.c` | Notification lifecycle integration |
| `linux_engine/src/notification.c` | Heartbeat worker and synchronized serial transmission |
| `linux_engine/src/serial.c` | Shared framed transmission |

The observed `git diff --check` completed without diagnostic output. Before adding this document, the six changed files contained 179 insertions and 45 deletions. Runtime snapshots, logs, local evidence and personal reports are not source deliverables.

## 9. Limitations and future work

- The Linux heartbeat indicates that valid messages reached firmware; it is not proof that the packet capture or analysis thread is progressing.
- Serial writes and drain operations are not demonstrated to have a bounded worst-case duration. There is no certified hard real-time latency claim.
- Automatic re-open handles the tested serial transport interruptions; a serial collector that is terminated must be restarted by a process supervisor or operator.
- The existing firmware UART receive error callback and rearm logic were inspected, but exhaustive parity, framing, overrun and queue-saturation tests were not performed.
- Watchdog reset cause and post-reset health were observed; a complete fault trajectory, measured recovery latency, repeated fault campaign and long-duration stress tests remain future work.
- The dashboard is read-only, uses log records and reported health, and is intended for a local laboratory. A reported alert or simulated block is not proof of successful packet prevention.
- Future work includes engine liveness instrumentation, sustained throughput and resource benchmarks, improved shutdown behavior, and more comprehensive reliability testing.

## 10. Status

Module 18 implementation and laboratory reliability checks are complete for the tested scope. Normal firmware is restored, the STM32 is reporting live healthy telemetry, and the source changes are ready for version control review.
