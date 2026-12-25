# Module 5 - Network Protocol Parsing

## Objective
Decode captured packet bytes into meaningful network protocol information.

## Source files
- [packet_parser.c](../linux_engine/packet_parser.c)
- [ipv4_parser.c](../linux_engine/ipv4_parser.c)
- [protocol_parser.c](../linux_engine/protocol_parser.c)

## Implementation stages
1. Ethernet header parsing: source and destination MAC addresses and EtherType.
2. IPv4 parsing: version, header length (IHL), total length, TTL, protocol number, source and destination IP.
3. TCP parsing: source and destination ports, header length and flags.
4. UDP parsing: ports and length.
5. ICMP parsing: type, code and echo request/reply identification.

## Important concepts
- Network byte order and conversion of numeric fields.
- Byte offsets, masking and shifting.
- Captured length validation before reading header fields.
- Variable-length IPv4 and TCP headers.
- `inet_ntop()` for displaying binary IP addresses.

## Data flow
```text
Captured frame -> Ethernet -> IPv4 -> TCP / UDP / ICMP
```

## Build example
```bash
cd linux_engine
gcc -Wall -Wextra protocol_parser.c -o protocol_parser -lpcap
sudo ./protocol_parser
```
Use normal local traffic, such as ping, and compare the output with tcpdump.

## Verified results
Ethernet, IPv4, TCP, UDP and ICMP decoding were implemented in the successive parser versions; local ICMP and UDP parsing outputs were observed during development.

## Limitations
This is an educational IPv4-oriented parser, not a complete implementation of all link types, protocols, IP reassembly or TCP stream reassembly.

## Status
Completed. The parser logic was subsequently integrated into the threaded engine.
