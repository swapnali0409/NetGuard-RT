# NetGuard-RT Engineering Documentation

This directory is a concise revision and project-development record. Modules 1–4 follow the original project README; Modules 5–11 group the subsequent implementation milestones documented in the Git history and recorded development tests.

| Module | Documentation |
| --- | --- |
| 1 | [Linux Development Environment Setup](module01_linux_setup.md) |
| 2 | [Initial Network Packet Capture with tcpdump](module02_tcpdump.md) |
| 3 | [Network Interface Discovery](module03_interface_discovery.md) |
| 4 | [Live Network Packet Capture Engine](module04_live_packet_capture.md) |
| 5 | [Network Protocol Parsing](module05_protocol_parsing.md) |
| 6 | [Multithreaded Packet Capture and Processing](module06_multithreading.md) |
| 7 | [Rule-Based Intrusion Detection System (IDS)](module07_intrusion_detection.md) |
| 8 | [Intrusion Prevention System (IPS) and Lab Firewall Integration](module08_intrusion_prevention.md) |
| 9 | [STM32 FreeRTOS Security Supervisor and UART Integration](module09_freertos_uart_integration.md) |
| 10 | [FreeRTOS System Health, Heartbeat and Watchdog](module10_health_watchdog.md) |
| 11 | [Modbus TCP Industrial Protocol Security](module11_modbus_security.md) |
| 12 | [Embedded Linux Deployment](module12_buildroot.md) |
| 13 | [Modular Architecture and Optimization](module13_modular_architecture.md) |

## How to revise
1. Read the objective and implementation stages.
2. Review the source files, key commands and concepts.
3. Recall the verified results and limitations.
4. Explain the decisions in your own words.

The recorded tests are educational laboratory or bench results, not industrial certification, hard real-time guarantees or production security validation.

## Experimental evidence

Each module above now includes an **Experimental results and validation** section. Original output screenshots are stored in [evidence/](evidence/); other modules use selected terminal transcripts and measured result tables from the recorded development sessions. Screenshots are original captures, not recreated images. No new experiments were run for this documentation update. The distinction between simulation, isolated firewall tests, physical STM32 bench tests and QEMU deployment is retained.

- [Module 14 - Kernel Programming and Device Driver Integration](module14_kernel_integration.md)
- [Module 15 — Advanced Industrial Protocol Security](module15_advanced_modbus_security.md)
- [Module 16 — Hybrid Industrial Network Testbench](module16_hybrid_industrial_testbench.md)

- [Module 17 - Real-Time Monitoring Dashboard](module17_realtime_monitoring_dashboard.md)
- [Module 18 - System Reliability and Fault Recovery](module18_system_reliability_and_fault_recovery.md)
- [Module 19 - Performance Benchmarking and Optimization](module19_performance_benchmarking_and_optimization.md)
- [Module 20 - Security Hardening and Secure Execution](module20_security_hardening_and_secure_execution.md)
- [Module 21 - Linux Deployment and Service Management](module21_linux_deployment_and_service_management.md)
- [Module 22 - Final System Integration and Validation](module22_final_system_integration_and_validation.md)
