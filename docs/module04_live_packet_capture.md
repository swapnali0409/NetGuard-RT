# Module 4 - Live Network Packet Capture Engine

## Objective
Develop a custom live packet capture application using C and libpcap instead of relying on tcpdump.

## Source file
- [packet_capture.c](../linux_engine/packet_capture.c)

## Implementation
- Opened the loopback interface with `pcap_open_live()`.
- Used `pcap_loop()` with a callback to process packets.
- Extracted original length, captured length and capture timestamps from the packet header.
- Closed the capture handle using `pcap_close()`.

## Build and test
```bash
cd linux_engine
gcc -Wall -Wextra packet_capture.c -o packet_capture -lpcap
sudo ./packet_capture
```
In a second terminal:
```bash
ping -c 4 127.0.0.1
```

## Verified results
- Eight captured packets in the documented initial experiment.
- Observed captured frame length: 98 bytes.
- Ping packet loss: 0%.
- Successful callback processing and capture termination.

## Why 98 bytes?
| Component | Bytes |
| --- | ---: |
| Ethernet-style capture header | 14 |
| IPv4 header (no options in this example) | 20 |
| ICMP header | 8 |
| ICMP data | 56 |
| Total | 98 |

The loopback capture format in this experiment includes an Ethernet-style header even though no physical Ethernet transmission takes place.

## Learning outcome
Callback functions, packet metadata, snapshot length, timestamps and Linux execution privileges.

## Limitations
Initial capture was fixed-count and interface-specific. It did not yet parse protocol fields or filter unrelated traffic.

## Status
Completed.

## Experimental results and validation

### Live packet capture and normal ping

![Two original terminals showing live packet metadata and successful ping](evidence/04-live-packet-capture.webp)

*Original terminal screenshot, 16 December 2026.*

| Measurement | Observed |
| --- | --- |
| Ping requests sent | 4 |
| Ping replies received | 4 |
| Packet loss | 0% |
| Captured records | 8 |
| Captured frame length | 98 bytes |

**Observation:** The packet callback produced individual packet lengths and timestamps while the second terminal generated normal local traffic. The capture terminated successfully at its configured packet limit.
