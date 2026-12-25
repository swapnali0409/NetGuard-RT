# Module 2 - Initial Network Packet Capture with tcpdump

## Objective
Understand how a network packet is generated and captured before implementing a custom packet capture engine.

## Implementation
Used two terminals on the Ubuntu VM. The loopback interface `lo` allows communication within the same system without a physical network cable.

Terminal 1:
```bash
sudo tcpdump -i lo -nn -c 8 icmp
```

Terminal 2:
```bash
ping -c 4 127.0.0.1
```

## Important concepts
- ICMP echo request (type 8) and echo reply (type 0).
- Source and destination IP addresses.
- Round-trip time and packet loss.
- `-i`: select interface; `-nn`: disable address and service-name resolution; `-c`: stop after the specified packet count.
- Packet capture requires appropriate privileges.

## Data flow
```text
ping application -> Linux network stack -> lo
                                       -> tcpdump capture
```

## Verified results
- Four echo requests and four echo replies.
- Eight packets captured.
- Zero ping packet loss in the documented experiment.
- Both communicating endpoints used 127.0.0.1.

## Learning outcome
tcpdump is an independent reference tool for checking what the custom NetGuard-RT engine sees.

## Limitations
Only local loopback traffic was examined. No packet decoding or detection logic was implemented by NetGuard-RT yet.

## Status
Completed. Results are recorded in the [initial project README](../README.md).

## Experimental results and validation

### Loopback ICMP capture

![tcpdump output showing four echo requests and four echo replies](evidence/01-tools-and-tcpdump.webp)

*Original terminal screenshot, 16 December 2026.*

Selected lines from the screenshot:

```text
8 packets captured
16 packets received by filter
0 packets dropped by kernel
```

**Observation:** Four requests and four replies were displayed. The filter-received count is distinct from the number of displayed packets; it should not be interpreted as packet loss. This is an initial local capture experiment, not a throughput test.
