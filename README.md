# NetGuard-RT

### Real-Time Embedded Industrial Network Security System

**Embedded Linux | FreeRTOS | STM32 | Industrial Cybersecurity**

**Project status:** All 22 planned modules completed and validated
within a controlled laboratory environment.

## Overview

NetGuard-RT is a hybrid embedded network security prototype that
combines a Linux-based intrusion detection and prevention engine
with an STM32 FreeRTOS-based security supervisor.

The project monitors network traffic, analyzes industrial
communication, identifies suspicious activity, delivers security
events to embedded hardware and provides live system monitoring
through a web dashboard.

## System Architecture

```mermaid
flowchart TD
    A[Virtual Modbus PLC and Client] --> B[Linux Packet Capture - libpcap]
    B --> C[Thread-Safe Packet Queue]
    C --> D[Network Protocol Parser]
    D --> E[IDS and IPS Policy Engine]
    E --> F[Security and Prevention Logs]
    E --> G[Linux Kernel Event FIFO]
    E --> H[UART Security Notifications]
    H --> I[STM32 FreeRTOS Supervisor]
    I --> J[LED Alerts and Watchdog]
    I --> K[Hardware Telemetry Collector]
    B --> L[Linux Performance Telemetry]
    F --> M[Flask Monitoring Dashboard]
    K --> M
    L --> M
```

## Key Features

### Linux Security Engine

- Live packet capture using libpcap and BPF filters.
- Ethernet, IPv4, TCP, UDP and ICMP protocol analysis.
- POSIX threads, mutexes and condition variables.
- Producer-consumer packet processing architecture.
- Rule-based suspicious traffic detection.
- Simulated intrusion prevention and protected-IP allowlists.
- Restricted nftables enforcement in an isolated laboratory.

### Industrial Protocol Security

- Modbus TCP frame inspection.
- Function code and register access policies.
- Device and Unit ID validation.
- Request rate monitoring.
- Virtual PLC-based industrial communication testbench.

### STM32 FreeRTOS Supervisor

- STM32 NUCLEO-F446RE hardware integration.
- Interrupt-based UART reception.
- Queue-based security event processing.
- Severity-based LED indication.
- Task heartbeat and health monitoring.
- Independent watchdog recovery.
- Automatic serial communication reconnection.

### Linux Kernel Integration

- Custom Linux character device driver.
- Kernel FIFO-based security event communication.
- User-space to kernel-space event delivery.
- Controlled device permissions.

### Monitoring Dashboard

- Security alerts and IPS event history.
- Alert category visualization.
- Live packet processing and queue metrics.
- CPU and memory utilization.
- Hardware telemetry and task health.
- Linux and STM32 communication status.
- Recorded performance benchmarks.
- Stale telemetry detection.

### Deployment and Reliability

- Basic Buildroot cross-compilation and QEMU deployment.
- Continuous packet capture mode.
- systemd service management and automatic restart.
- Least-privilege execution using CAP_NET_RAW.
- Compiler and linker security hardening.
- Graceful shutdown and resource cleanup.
- Log rotation and retained log monitoring.
- Automatic hardware disconnection recovery.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming | C, Embedded C, Python |
| Operating systems | Linux, FreeRTOS |
| Hardware | STM32 NUCLEO-F446RE |
| Linux programming | POSIX threads, libpcap, signals |
| Kernel programming | Character device driver, kernel FIFO |
| Communication | UART, TCP/IP, Modbus TCP |
| Security | IDS, simulated IPS, nftables, BPF |
| Dashboard | Flask, HTML, CSS, JavaScript |
| Deployment | Buildroot, QEMU, systemd |
| Development tools | GCC, STM32CubeIDE, Git, VirtualBox |

## Performance and Validation

| Metric | Observed Result |
|---|---|
| Completed development modules | 22 of 22 |
| Automated regression tests | 76 passed, 0 failed |
| Extended benchmark packets processed | 72,000 across 12 runs |
| Reported libpcap drops | 0 in those benchmark runs |
| Mean Modbus request-to-alert-log latency | 504.942 ms to 27.940 ms |
| Mean alert latency reduction | Approximately 94.5% |
| Queue-full wait reduction | Approximately 94% |
| STM32 automatic reconnection | Verified |
| Watchdog-based recovery | Verified |
| Kernel event delivery | Verified |
| systemd automatic restart | Verified |

Performance figures were measured in controlled local experiments.
They are not guaranteed production throughput or hard real-time
latency bounds.

## Repository Structure

    NetGuard-RT/
    |-- linux_engine/     Linux security engine and tests
    |-- firmware/         STM32 FreeRTOS firmware
    |-- kernel_module/    Linux kernel event driver
    |-- dashboard/        Flask monitoring interface
    |-- buildroot/        Embedded Linux configuration
    |-- deploy/           Service and deployment configuration
    |-- tests/            Industrial communication testbench
    |-- docs/             Technical documentation
    `-- README.md

## Build and Test

Clone the completed development branch:

```bash
git clone -b phase2/modular-architecture \
    https://github.com/swapnali0409/NetGuard-RT.git

cd NetGuard-RT/linux_engine
make

bash tests/run_security_regression.sh
```

The Linux build requires GCC, make and libpcap development
headers. Additional hardware, dashboard and deployment setup
is documented in the corresponding modules.

## Technical Documentation

- [Engineering documentation](docs/README.md)
- [Linux kernel integration](docs/module14_kernel_integration.md)
- [Advanced Modbus security](docs/module15_advanced_modbus_security.md)
- [Monitoring dashboard](docs/module17_realtime_monitoring_dashboard.md)
- [System reliability](docs/module18_system_reliability_and_fault_recovery.md)
- [Performance benchmarking](docs/module19_performance_benchmarking_and_optimization.md)
- [Security hardening](docs/module20_security_hardening_and_secure_execution.md)
- [Linux deployment](docs/module21_linux_deployment_and_service_management.md)
- [Final system validation](docs/module22_final_system_integration_and_validation.md)

## Project Scope

NetGuard-RT is an educational engineering prototype validated
using a virtual industrial PLC, isolated networking experiments
and physical STM32 hardware.

Default intrusion prevention actions are simulated. Actual
firewall enforcement is restricted to the designated laboratory
environment.

Production certification, physical industrial network deployment
and hard real-time guarantees are outside the validated scope.

## Author

Swapnali Rathod

Electronics and Telecommunication Engineering
Pune Institute of Computer Technology

Technical interests: Embedded Systems, Firmware Development,
Embedded Linux, FreeRTOS and Industrial Cybersecurity.
