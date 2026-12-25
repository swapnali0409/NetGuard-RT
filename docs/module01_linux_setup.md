# Module 1 - Linux Development Environment Setup

## Objective
Prepare a Linux development environment and understand the basic tools needed to build a network security application in C.

## Implementation
- Set up Ubuntu in VirtualBox on the development laptop.
- Explored network interfaces, IP addressing, routing and the loopback interface.
- Installed GCC, libpcap development headers, tcpdump and Git.
- Learned directory navigation, terminal editing, compilation and version control.

## Important commands
| Command | Purpose |
| --- | --- |
| `pwd`, `ls`, `cd` | Navigate the filesystem |
| `nano file.c` | Edit source code |
| `ip addr`, `ip route` | Inspect network interfaces and routes |
| `uname -r` | Check the running kernel version |
| `gcc --version` | Verify compiler availability |
| `tcpdump --version` | Verify packet capture tool |
| `git --version` | Verify Git installation |
| `sudo apt install build-essential libpcap-dev tcpdump git` | Install essential development tools |

## Verified results
- Ubuntu development environment operational.
- GCC, libpcap, tcpdump and Git available for project development.
- Linux networking commands and local communication explored.

## Learning outcome
Linux provides the OS, networking stack and development tools; VirtualBox provides the virtual machine. Using Ubuntu inside a VM is a development setup, not yet a customized embedded Linux deployment.

## Limitations
No custom network capture application at this stage.

## Status
Completed. See the [initial project README](../README.md).

## Experimental results and validation

### Development environment verification

![Original terminal screenshot showing GCC, tcpdump, libpcap and Git versions](evidence/01-tools-and-tcpdump.webp)

*Original terminal screenshot, 16 December 2026. The same session also contains the first ICMP capture.*

| Tool | Version shown |
| --- | --- |
| GCC | 13.3.0 |
| tcpdump | 4.99.4 |
| libpcap | 1.10.4 |
| Git | 2.43.0 |

**Observation:** The development tools were installed and available from the Ubuntu shell. These are host-tool versions, not the later Buildroot target versions.
