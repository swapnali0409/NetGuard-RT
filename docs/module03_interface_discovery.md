# Module 3 - Network Interface Discovery

## Objective
Implement a C application that discovers available packet capture interfaces using libpcap.

## Source file
- [interfaces.c](../linux_engine/interfaces.c)

## Implementation
1. Call `pcap_findalldevs()` to obtain a linked list of capture devices.
2. Traverse the list and display interface names and descriptions.
3. Check for errors and missing descriptions.
4. Release the allocated list using `pcap_freealldevs()`.

## Build and run
```bash
cd linux_engine
gcc -Wall -Wextra interfaces.c -o interfaces -lpcap
./interfaces
```

## Verified results
Eight capture interfaces were reported in the original development environment: enp0s3, any, lo, bluetooth-monitor, nflog, nfqueue, dbus-system and dbus-session.

The exact list depends on the host configuration. Not every capture device represents a physical Ethernet port.

## Learning outcome
- C structures, pointers and linked list traversal.
- External library integration and memory ownership.
- Resource cleanup and error handling.
- Difference between a physical interface, a virtual interface and a special capture device.

## Limitations
The original application lists interfaces; automatic selection of the appropriate deployment interface is not implemented here.

## Status
Completed.

## Experimental results and validation

### Interface discovery result

![C libpcap interface discovery terminal output with eight capture devices](evidence/03-interface-discovery.webp)

*Original terminal screenshot, 16 December 2026, after correcting a compilation typo.*

| Result | Observed |
| --- | --- |
| Capture devices | 8 |
| Loopback device | lo |
| Virtual network interface | enp0s3 |
| Other capture devices | any, bluetooth-monitor, nflog, nfqueue, dbus-system, dbus-session |

**Observation:** The application returned device names and descriptions dynamically using libpcap. The listed devices are specific to this VM.
