# Module 17 - Real-Time Monitoring Dashboard

**Project:** NetGuard-RT  
**Date:** 26 December 2026  
**Status:** Dashboard, live alert updates and STM32 telemetry implemented and verified. Telemetry restart was observed; the stale-status transition is not yet recorded.

## Objective

Develop a local, read-only web dashboard that collects and presents recorded network security alerts, IPS activity and physical STM32/FreeRTOS health telemetry without changing the packet analysis or prevention logic.

## Environment

| Component | Configuration |
|---|---|
| Linux host | Ubuntu in VirtualBox, x86-64 |
| Backend | Python 3.12.3, Flask 3.1.3 |
| Frontend | HTML, CSS and JavaScript |
| Server | `http://127.0.0.1:5000` |
| Network testbench | Virtual Modbus TCP PLC on `127.0.0.1:1502` |
| Physical controller | STM32F446RE Nucleo, FreeRTOS |
| Serial interface | ST-LINK virtual COM port, `/dev/ttyACM0`, 115200 baud |
| Dashboard update interval | Approximately 3 seconds after each refresh completes |
| Telemetry freshness threshold | 5 seconds |

## Submodules

| Submodule | Implementation | Verification |
|---|---|---|
| 17.1 | Identify log and hardware data sources | Existing Linux logs identified |
| 17.2 | Create Flask application and local API | HTTP requests returned 200 |
| 17.3 | Parse log records and expose structured JSON | Counts and recent events displayed |
| 17.4 | Build dashboard layout, charts and event table | Browser output verified |
| 17.5 | Connect live Linux security alerts | Alert count increased from 47 to 48 and then 49 |
| 17.6 | Collect STM32 health reports over UART | Live API report with age 0.3 s |
| 17.7 | Validate integrated system and interruption handling | Live detection and collector restart verified; stale-status display confirmation pending |
| 17.8 | Record implementation and results | Technical documentation prepared |

## Architecture

```text
Virtual Modbus Client <---- TCP ----> Virtual PLC
                         127.0.0.1:1502
                              |
                       libpcap capture
                              |
                    NetGuard-RT Linux Engine
                    parser -> IDS / IPS
                         |          |
                         |          +--> Existing UART event notification
                         |                     |
                         v                     v
                  Security / IPS logs       STM32 + FreeRTOS
                         |                     |
                    log_reader.py       UART health reports
                         |                     |
                         |              stm32_health.py
                         |                     |
                         |              runtime JSON snapshot
                         |                     |
                         +----------+----------+
                                    |
                                 Flask API
                                    |
                       HTML / CSS / JavaScript
                                    |
                             Local browser
```

This is a monitoring interface, not an inline traffic enforcement gateway. The optional kernel event FIFO developed in Module 14 remains available in the project but is not a dashboard data source. Kernel event publishing was disabled during the Module 17 live alert demonstration.

## Source files

| Path | Responsibility |
|---|---|
| `dashboard/app.py` | Flask routes and API responses |
| `dashboard/log_reader.py` | Parse, validate and aggregate Linux log records |
| `dashboard/stm32_health.py` | Read UART health reports and maintain a freshness-aware JSON snapshot |
| `dashboard/templates/index.html` | Dashboard page |
| `dashboard/static/dashboard.css` | Responsive visual styling |
| `dashboard/static/dashboard.js` | API requests, charts, event filtering and status display |
| `dashboard/requirements.txt` | Python package dependency versions |
| `dashboard/runtime/stm32_health.json` | Generated local runtime snapshot; exclude from Git |

The existing Linux engine source files and firmware implement the underlying security and health logic.

## Log processing and REST API

Example actual security record:

```text
[2026-12-26 17:04:12] [ALERT] Modbus Policy Violation | Source: 127.0.0.1
```

Example existing IPS record:

```text
[2026-12-22 19:49:02] [IPS] SIMULATED BLOCK | IP: 10.10.10.25
```

The parser reads complete records, validates timestamps and IP addresses, aggregates totals and counts by event type, date and source, and returns up to 50 recent records per log. Invalid records are counted as skipped. Missing or unreadable files are reported as unavailable rather than treated as an empty successful log.

| Endpoint | Purpose |
|---|---|
| `GET /` | Render dashboard |
| `GET /api/health` | Report API service and log availability |
| `GET /api/dashboard` | Return aggregated security, prevention and STM32 telemetry data |

API reachability and log availability do not prove that the Linux capture engine is currently running.

## Dashboard functionality

- Security alert totals and IPS record totals.
- Separate simulated block and logged lab firewall action counts.
- Historical alert counts by recorded calendar date, up to 14 dates.
- Alert category distribution and IPS action breakdown.
- System data-source availability and STM32 task health.
- Recent event table, security/IPS tabs and filtering by IP, event or date.
- Automatic refresh, manual refresh and pause controls.
- Stale or unavailable hardware telemetry indicators.

Historical logs contain laboratory and synthetic test records. Counts represent log entries, not necessarily distinct incidents or successful prevention. Missing dates in the history are not plotted as zero-traffic days.

## STM32 hardware telemetry

The serial collector operates as a separate process. It detects a system-health report header, collects the expected fields, then writes a complete JSON snapshot using a temporary file and atomic replacement. Monotonic time measures report age; the Linux boot ID prevents an earlier boot's snapshot from being treated as current.

```text
/dev/ttyACM0 -> serial report collector -> runtime/stm32_health.json
                                         |
                                         v
                                  Flask read_health()
                                         |
                           live / stale / unavailable
```

A report is live when its age is between zero and five seconds. Older reports are stale; a missing, unreadable or invalid snapshot is unavailable. Fresh telemetry does not itself prove that the separate firmware Linux-heartbeat link is connected.

## Setup and run

Use a separate terminal for each long-running process. Run these commands from the authorized local testbench only.

### 1. Dashboard server

```bash
cd ~/NetGuard-RT/dashboard
source ~/netguard_dashboard_env/bin/activate
python app.py
```

For a new installation, create a Python virtual environment and install the dependencies from `requirements.txt`.

Open `http://127.0.0.1:5000` in the Ubuntu browser.

### 2. STM32 collector

Attach the programmed STM32 and make its serial device available to the Ubuntu VM. Ensure the current user has appropriate serial-device permission. Close other serial readers before starting the collector.

```bash
cd ~/NetGuard-RT/dashboard
source ~/netguard_dashboard_env/bin/activate
python stm32_health.py
```

### 3. Virtual PLC and Linux engine

In separate terminals:

```bash
cd ~/NetGuard-RT/tests/modbus
source ~/modbus_env/bin/activate
python modbus_server.py
```

```bash
cd ~/NetGuard-RT/linux_engine
make
sudo env NETGUARD_KERNEL_EVENTS=0 stdbuf -oL -eL ./build/netguard "tcp port 1502"
```

The capture interface is loopback and the current engine has a finite packet capture limit. Keep the logs in the Linux engine directory so the dashboard reads the correct files.

### 4. Check the monitoring API

```bash
curl -s http://127.0.0.1:5000/api/health
curl -s http://127.0.0.1:5000/api/dashboard | python3 -m json.tool
```

## Observed results

### Initial dashboard counts

| Metric | Observed value |
|---|---:|
| Security alerts | 47 |
| IPS records | 60 |
| Simulated blocks | 38 |
| Simulated unblocks | 18 |
| Protected-IP block skips | 3 |
| Lab firewall block records | 1 |

The initial IPS breakdown accounts for all 60 recorded IPS actions. The lab firewall entry is a recorded action, not independent proof of prevention.

### Live security event validation

A controlled read of register address 4 (outside the allowed address range 0–3) was issued against the local virtual PLC. NetGuard-RT reported a Modbus policy violation, and the dashboard security alert count increased through 47, 48 and 49 during the live tests.

Actual final client response:

```text
ReadHoldingRegistersResponse(dev_id=1, transaction_id=1, address=0, count=0, bits=[], registers=[0], status=1)
```

The PLC returned a register value. This establishes detection and monitoring of a policy violation, not prevention of the request. The protected loopback address is not blocked.

### Physical hardware telemetry

Actual API sample, 26 December 2026:

```json
{
    "age_seconds": 0.3,
    "report": {
        "Dropped Bytes": "0",
        "Dropped Events": "0",
        "IWDG Refresh": "915",
        "LED Drops": "0",
        "LED Task": "OK",
        "Linux Link": "DISCONNECTED",
        "Rearm Errors": "0",
        "Security Task": "OK",
        "System Tasks": "HEALTHY",
        "UART Errors": "168",
        "UART Task": "OK",
        "Uptime": "939188 ms",
        "Watchdog Reset": "NO"
    },
    "status": "live"
}
```

The three task-health fields were OK, watchdog refreshes were reported and the UART error count was nonzero. The Linux heartbeat link was disconnected even though the board was transmitting fresh health reports. The lifetime UART error counter was unchanged across the supplied consecutive samples; its cause has not been established.

Actual collector output after restarting:

```text
STM32 telemetry collector started
[STM32] HEALTHY | Uptime: 1361285 ms
[STM32] HEALTHY | Uptime: 1362312 ms
[STM32] HEALTHY | Uptime: 1363339 ms
...
[STM32] HEALTHY | Uptime: 1382852 ms
```

### Telemetry interruption check

1. Stop only the STM32 collector while keeping the dashboard server running.
2. Wait at least 10 seconds and check the STM32 API status and dashboard.
3. Restart the collector and verify the API and dashboard return to live status.

**Recorded outcome:** Collector restart and new health reports observed; stale-status display confirmation pending.

## Advantages and applications

- Centralizes recorded security events and firmware health without manually reading each terminal or log file.
- Separates monitoring from the Linux packet-analysis engine and firmware.
- Distinguishes simulated IPS actions from recorded lab firewall actions.
- Provides a local industrial-network laboratory monitoring interface for testing Modbus policies and embedded health reporting.
- Allows event filtering and visibility into hardware-report freshness.

## Current limitations

- The virtual PLC is a software simulation, not a deployed industrial PLC.
- The dashboard is passive and read-only; it does not enforce access decisions.
- Flask is running a local development server. Production deployment would require an appropriate server, authentication, access control and transport security.
- Full log aggregation on refresh may become costly for large logs; persistent storage, rotation and performance testing remain future work.
- Only the most recent 50 records from each source are loaded for interactive filtering.
- Linux capture-engine liveness is not measured directly by this dashboard.
- Hardware telemetry is a point-in-time report; no automatic serial reconnection or heartbeat generation is implemented by the collector.
- UART error history is nonzero, and long-duration fault-injection and communication reliability tests are pending.
- End-to-end alert delivery latency and hard real-time guarantees have not been measured.

## Status and next development

The monitoring prototype is running locally with actual Linux security logs and health data from a physical STM32. Module 18 will focus on FreeRTOS fault handling, health-state transitions, communication reliability and controlled recovery tests.
