# Module 7 - Rule-Based Intrusion Detection System (IDS)

## Objective
Recognize suspicious network behavior and record security alerts without depending on an existing IDS engine.

## Source files
- [ids_engine.c](../linux_engine/ids_engine.c)
- [ids_test.c](../linux_engine/ids_test.c)
- [icmp_test.c](../linux_engine/icmp_test.c)
- [port_scan_test.c](../linux_engine/port_scan_test.c)
- [ids_integration_test.c](../linux_engine/ids_integration_test.c)

## Detection rules
- Suspicious or unusual TCP flag combinations (SYN+FIN, SYN+RST, NULL and Xmas patterns).
- ICMP echo-request rate above a simple threshold.
- Multiple distinct TCP destination ports from the same source within a time window.

The port scan rule alerts on the sixth distinct destination port within the configured five-second window. The ICMP tracking was subsequently improved per source in Module 8.

## Implementation
Packet decoding -> rule evaluation -> source identification -> timestamped security alert.

A rule-based IDS compares observed traffic with explicitly programmed conditions. It does not prove that a source is malicious; alerts indicate suspicious behavior.

## Build and run an isolated integration test
```bash
cd linux_engine
gcc -Wall -Wextra ids_integration_test.c -o ids_integration_test -lpcap -pthread
./ids_integration_test
tail -n 6 security_alerts.log
```

## Verified results
The integration test logged six alert categories: suspicious SYN+FIN, suspicious SYN+RST, NULL flags, possible Xmas scan, possible ICMP flood and possible port scan. Normal repeated access to a single port did not trigger the distinct-port threshold in the reported test.

## Learning outcome
Stateful counters, time windows, bit masking, source tracking, detection policies, false positives and append-only file logging.

## Limitations
Thresholds are experimental; false-positive rates, evasion resistance and real-world accuracy have not been measured.

## Status
Completed in controlled software and local lab tests.

## Experimental results and validation

### Rule-based detection and log verification

**Recorded terminal output — 20 December 2026.** Excerpt from the isolated integration test:

```text
===== NORMAL TRAFFIC =====
Distinct Ports: 1 | Source: 192.168.1.10

===== SUSPICIOUS TRAFFIC =====
Distinct Ports: 1 | Source: 192.168.1.20
Distinct Ports: 2 | Source: 192.168.1.20
Distinct Ports: 3 | Source: 192.168.1.20
Distinct Ports: 4 | Source: 192.168.1.20
Distinct Ports: 5 | Source: 192.168.1.20
Distinct Ports: 6 | Source: 192.168.1.20
[ALERT] Possible Port Scan Detected!
Suspicious Source IP: 192.168.1.20
```

Recorded `tail -n 6 security_alerts.log` output:

```text
[2026-12-20 15:38:17] [ALERT] Suspicious SYN+FIN | Source: 192.168.1.20
[2026-12-20 15:38:17] [ALERT] Suspicious SYN+RST | Source: 192.168.1.20
[2026-12-20 15:38:17] [ALERT] NULL TCP Flags | Source: 192.168.1.20
[2026-12-20 15:38:17] [ALERT] Possible Xmas Scan | Source: 192.168.1.20
[2026-12-20 15:38:17] [ALERT] Possible ICMP Flood | Source: 192.168.1.30
[2026-12-20 15:38:17] [ALERT] Possible Port Scan | Source: 192.168.1.40
```

**Observation:** The normal single-port case did not raise the port-scan alert. The synthetic suspicious cases produced six logged rule categories. This verifies the tested conditions, not detection accuracy on real-world networks.
