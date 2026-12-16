# NetGuard-RT

### Real-Time Industrial Network Intrusion Detection and Prevention System Using Embedded Linux and FreeRTOS

**Project Status:** Under Active Development  
**Domain:** Embedded Systems | Industrial Cybersecurity | Computer Networks  
**Development Language:** C/C++  
**Development Environment:** Ubuntu Linux

---

## 1. Introduction

NetGuard-RT is an ongoing project focused on developing a lightweight network security system for industrial and embedded applications.

The idea is to build a system that can continuously monitor network traffic, understand communication between devices, identify suspicious network activity and take appropriate preventive actions.

Instead of directly using an existing intrusion detection system, I want to understand how these systems work internally by developing the major components from scratch using C/C++, Linux system programming and FreeRTOS.

The project will gradually integrate network packet capturing, protocol analysis, multithreading, intrusion detection, firewall-based prevention and real-time security event handling.

---

## 2. Motivation Behind This Project

During my previous embedded systems projects and internships, I worked with microcontrollers, industrial sensor data acquisition, peripheral communication protocols and IoT-based applications.

While working on these systems, I became interested in understanding what happens beyond the microcontroller level, especially how devices communicate over networks, how operating systems manage network communication and how industrial systems are protected from unauthorized access.

Modern industrial systems are becoming increasingly connected through Ethernet, IoT gateways and remote monitoring platforms. Although this connectivity improves automation and accessibility, it also introduces cybersecurity challenges.

This motivated me to start NetGuard-RT, where I can combine my existing embedded systems knowledge with Linux, operating systems, computer networking and network security.

My main objective is not just to complete a project but to understand the technologies involved and their practical industrial applications.

---

## 3. Problem Statement

Industrial environments consist of interconnected devices such as PLCs, sensors, controllers, industrial gateways, SCADA systems and monitoring stations.

These devices continuously exchange important operational data over communication networks.

Unauthorized communication, abnormal network traffic or malicious activity can affect system availability, reliability and security.

Some common network security challenges include:

- Unauthorized device communication.
- Abnormal network traffic.
- Network scanning activities.
- Excessive packet transmission.
- Unauthorized access to industrial services.
- Suspicious industrial protocol requests.
- Failure of network monitoring applications.

NetGuard-RT aims to explore these challenges by developing a lightweight network monitoring and security system suitable for experimental embedded and industrial environments.

---

## 4. Why the Name NetGuard-RT?

The project name represents its main functionality.

| Term | Meaning |
|---|---|
| Net | Network communication and packet monitoring |
| Guard | Protection against suspicious network activity |
| RT | Real-time security event handling |

The name reflects the project's goal of combining network security with real-time embedded system concepts.

Real-time performance will be evaluated during the later development stages.

---

## 5. Project Objectives

The main objectives of this project are:

- Understand Linux networking and system programming.
- Develop a custom network packet capturing application.
- Analyze Ethernet, IPv4, TCP, UDP and ICMP protocols.
- Implement multithreaded network packet processing.
- Develop a rule-based intrusion detection engine.
- Implement firewall-based intrusion prevention.
- Integrate FreeRTOS for priority-based security event handling.
- Implement independent system health monitoring.
- Explore industrial communication using Modbus TCP.
- Deploy the application on a custom Embedded Linux platform.
- Evaluate system performance, reliability and resource utilization.

---

## 6. Proposed System Architecture

The system is planned to consist of two major processing units.

### Linux-Based Network Security Engine

The Linux system will be responsible for:

- Network interface discovery.
- Live packet capturing.
- Network protocol analysis.
- Packet filtering.
- Multithreaded packet processing.
- Intrusion detection.
- Firewall-based prevention.
- Security event logging.
- Industrial protocol monitoring.

### FreeRTOS-Based Security Supervisor

A microcontroller running FreeRTOS will be responsible for:

- Receiving security events from the Linux system.
- Priority-based event processing.
- System heartbeat monitoring.
- Fault detection.
- Security alert indication.
- Watchdog-based recovery of the supervisor.
- Monitoring the availability of the Linux security engine.

### Proposed Data Flow

Network Traffic  
↓  
Linux Network Interface  
↓  
Packet Capture Engine — libpcap  
↓  
Network Protocol Parser  
↓  
Packet Processing Queue  
↓  
Intrusion Detection Engine  
↓  
Security Decision Engine  
↓  
Firewall Action and Event Logging  
↓  
FreeRTOS Security Supervisor  
↓  
Alert and System Health Monitoring

The final architecture will be refined as the implementation progresses.

---

## 7. Technologies and Tools

| Technology | Purpose | Status |
|---|---|---|
| C | Network packet capturing and system programming | In use |
| C++ | Modular application development | Planned |
| Ubuntu Linux | Initial development environment | In use |
| VirtualBox | Linux virtualization | In use |
| GCC | Source code compilation | In use |
| libpcap | Live network packet capturing | In use |
| tcpdump | Packet capture verification | In use |
| Git | Version control | In use |
| GitHub | Project documentation and source code management | In use |
| Wireshark | Detailed network packet analysis | Planned |
| POSIX Threads | Multithreaded packet processing | Planned |
| Linux Sockets | Interprocess and network communication | Planned |
| nftables | Firewall-based packet filtering | Planned |
| FreeRTOS | Real-time security event processing | Planned |
| UART | Linux-to-microcontroller communication | Planned |
| Modbus TCP | Industrial protocol monitoring | Planned |
| Buildroot | Custom Embedded Linux development | Planned |
| GDB | Application debugging | Planned |
| CMake | Project build management | Planned |

---

## 8. Hardware and Software Requirements

### Current Hardware Setup

- Personal laptop.
- Ubuntu virtual machine running inside Oracle VirtualBox.
- Virtual Ethernet network interface.
- 4 GB RAM allocated to the virtual machine.

### Proposed Hardware Setup

- Linux-capable embedded development board.
- FreeRTOS-compatible microcontroller, such as ESP32 or STM32.
- UART or another suitable communication interface.
- LED or buzzer for security alert indication.
- Isolated industrial network test environment.

The final hardware platform will be selected based on compatibility, availability and project requirements.

### Current Software Setup

- Ubuntu Linux
- GCC 13.3.0
- libpcap 1.10.4
- tcpdump 4.99.4
- Git 2.43.0
- Nano text editor

---

## 9. Project Directory Structure

    NetGuard-RT/
    |
    |-- linux_engine/
    |   |-- interfaces.c
    |   |-- packet_capture.c
    |
    |-- firmware/
    |
    |-- security/
    |
    |-- tests/
    |
    |-- docs/
    |
    |-- .gitignore
    |-- README.md

### Directory Description

**linux_engine/**

Contains the Linux-based network security application, including packet capturing, interface discovery and future packet processing modules.

**firmware/**

Reserved for the FreeRTOS-based security supervisor and microcontroller firmware.

**security/**

Reserved for intrusion detection rules, firewall configurations and security policies.

**tests/**

Reserved for test cases, network experiments and performance evaluation.

**docs/**

Contains project documentation, architecture diagrams, screenshots, technical observations and learning notes.

The directory structure will evolve as additional modules are implemented.

---

## 10. Implementation Details

### Module 1: Linux Development Environment Setup

**Status: Completed**

The first stage involved preparing the Linux development environment using Ubuntu inside VirtualBox.

Before starting application development, I explored basic Linux commands, network interfaces, routing and packet communication.

Important commands used:

    pwd
    ls
    ip addr
    ip route
    uname -r
    gcc --version
    tcpdump --version
    git --version

I also installed the required development tools and libraries for C programming and network packet capturing.

This stage helped me understand the Linux development workflow, terminal commands, source code compilation and basic networking concepts.

### Module 2: Initial Network Packet Capturing Using tcpdump

**Status: Completed**

Before developing my own packet capturing application, I used tcpdump to understand how network traffic can be monitored in Linux.

Two terminals were used simultaneously.

Terminal 1 — Packet capturing:

    sudo tcpdump -i lo -nn -c 8 icmp

Terminal 2 — Packet generation:

    ping -c 4 127.0.0.1

The ping application generated four ICMP Echo Requests and received four ICMP Echo Replies.

The tcpdump application successfully captured eight packets.

This experiment helped me understand:

- Loopback communication.
- ICMP Echo Request and Echo Reply messages.
- Network packet generation.
- Packet capturing.
- Packet timestamps.
- Source and destination IP addresses.
- Round-trip time.
- Packet loss.

### Module 3: Network Interface Discovery

**Status: Completed**

**Source file:** linux_engine/interfaces.c

The first custom C application was developed to automatically discover available packet capture interfaces in Linux.

The application uses the libpcap library to retrieve interface information instead of depending on Linux terminal commands.

Important functions used:

| Function | Purpose |
|---|---|
| pcap_findalldevs() | Discover available packet capture interfaces |
| pcap_freealldevs() | Release dynamically allocated interface information |

The interface information is returned in the form of a linked list.

The application traverses this linked list and displays the name and description of each available interface.

#### Observed Output

    ===== NetGuard-RT =====

    Available Network Interfaces:

    1. enp0s3
    2. any
    3. lo
    4. bluetooth-monitor
    5. nflog
    6. nfqueue
    7. dbus-system
    8. dbus-session

    Total Interfaces: 8

The discovered interfaces include virtual Ethernet interfaces, loopback interfaces and special capture devices.

#### Concepts Learned

- C structures and pointers.
- Singly linked list traversal.
- Dynamic memory management.
- External library integration.
- Error handling.
- Linux network interface discovery.

### Module 4: Live Network Packet Capture Engine

**Status: Completed**

**Source file:** linux_engine/packet_capture.c

After successfully discovering network interfaces, I developed a custom C application for capturing live network packets.

The application currently monitors the Linux loopback interface and captures eight packets during each test execution.

Unlike the initial experiment using tcpdump, packet capturing is now performed by my own application using libpcap.

#### Implementation Workflow

1. Open the selected network interface.
2. Initialize the packet capture session.
3. Start the packet capture loop.
4. Receive captured packets through a callback function.
5. Extract packet metadata.
6. Display packet information.
7. Close the capture session and release resources.

#### Important Functions

| Function | Purpose |
|---|---|
| pcap_open_live() | Open a network interface for live packet capturing |
| pcap_loop() | Process captured network packets |
| packet_handler() | User-defined callback function |
| pcap_geterr() | Retrieve library error information |
| pcap_close() | Close the capture session |

#### Extracted Packet Information

- Packet number.
- Original packet length.
- Captured packet length.
- Capture timestamp in seconds and microseconds.

#### Callback-Based Packet Processing

Whenever libpcap delivers a captured packet, the packet_handler() callback function is executed.

The callback receives the packet header and a pointer to the captured packet data.

Currently, the application processes packet metadata. The actual packet bytes will be analyzed during the next implementation stage.

#### Observed Output

   <img width="952" height="802" alt="WhatsApp Image 2026-12-17 at 12 44 22 AM" src="https://github.com/user-attachments/assets/bbfea66e-45c1-44d9-8088-b804d64767ca" />
   <img width="956" height="808" alt="WhatsApp Image 2026-12-17 at 12 44 38 AM" src="https://github.com/user-attachments/assets/cfde80f3-689b-42ee-a763-fca6d3df4309" />
   <img width="942" height="800" alt="WhatsApp Image 2026-12-17 at 12 45 17 AM" src="https://github.com/user-attachments/assets/6b48ece4-0bde-4ef3-8092-ccfe65c96ff5" />

#### Concepts Learned

- Linux network programming.
- Callback functions.
- Function pointers.
- Packet capture sessions.
- Network packet metadata.
- Timestamp handling.
- Resource management.
- Linux execution privileges.

---

## 11. Testing and Experimental Results

The initial packet capture engine was tested using ICMP communication through the loopback interface.

### Test Configuration

| Parameter | Configuration |
|---|---|
| Operating system | Ubuntu Linux |
| Network interface | lo |
| Source IP address | 127.0.0.1 |
| Destination IP address | 127.0.0.1 |
| Test protocol | ICMP |
| Echo requests | 4 |
| Echo replies | 4 |
| Expected packets | 8 |

### Observed Results

| Test Parameter | Result |
|---|---|
| Network interface discovery | Successful |
| Available capture interfaces | 8 |
| Packet capture initialization | Successful |
| Packets captured | 8 |
| Observed packet length | 98 bytes |
| Captured packet length | 98 bytes |
| Ping packet loss | 0% |
| Timestamp extraction | Successful |
| Capture session termination | Successful |

### Understanding the Packet Length

During testing, the ping application displayed 64-byte ICMP messages, while my packet capture application displayed a packet length of 98 bytes.

The difference is due to additional protocol headers.

| Packet Component | Size |
|---|---|
| Ethernet-style header | 14 bytes |
| IPv4 header | 20 bytes |
| ICMP header | 8 bytes |
| ICMP payload | 56 bytes |
| Total | 98 bytes |

This experiment helped me understand how network data is encapsulated at different layers of the networking stack.

The Ethernet-style header is provided by the Linux loopback capture format. No physical Ethernet transmission was required for this experiment.

---

## 12. Installation and Execution

### Prerequisites

Install the required development tools on Ubuntu:

    sudo apt update

    sudo apt install build-essential libpcap-dev tcpdump git gdb cmake

### Clone the Repository

    git clone <repository-url>

    cd NetGuard-RT/linux_engine

### Compile the Interface Discovery Module

    gcc -Wall -Wextra interfaces.c -o interfaces -lpcap

### Execute the Interface Discovery Module

    ./interfaces

### Compile the Packet Capture Module

    gcc -Wall -Wextra packet_capture.c -o packet_capture -lpcap

### Execute the Packet Capture Module

    sudo ./packet_capture

Live packet capturing requires appropriate Linux privileges.

### Generate Test Traffic

Open another terminal and execute:

    ping -c 4 127.0.0.1

The packet capture application should display the captured packet information and terminate after processing eight packets.

The current implementation does not apply a protocol-specific capture filter, so unrelated loopback traffic may also be captured.

---

## 13. Challenges Faced During Development

### Understanding the Linux Development Environment

Initially, working directly with the Linux terminal was different from using microcontroller development environments.

I had to become familiar with directory navigation, file management, terminal-based editing and command-line compilation.

### Compilation and Syntax Errors

During the development of the C applications, I encountered compilation errors related to incorrect function arguments, missing semicolons and structure member names.

Reading compiler error messages helped me identify and correct these issues.

### Understanding Source Files and Executable Files

I encountered an issue where the application compiled successfully but could not be executed from the project directory.

The executable had been generated in a different directory.

Resolving this issue helped me understand the difference between source files, compiled executable files and the current working directory.

### Understanding Network Packet Structure

The difference between the packet length displayed by ping and the length displayed by the packet capture application initially required further investigation.

Understanding the Ethernet-style, IPv4 and ICMP headers helped explain the observed packet size.

These challenges have been an important part of my learning process and have improved my debugging and problem-solving skills.

---

## 14. Planned Implementation

### Network Packet Parsing

Extract meaningful information from captured network packets, including:

- Source and destination MAC addresses.
- Source and destination IP addresses.
- Network protocol type.
- TCP and UDP port numbers.
- TCP flags.
- ICMP message types.
- Packet payload information.

Packet parsing will include validation of packet lengths and protocol headers.

### Multithreaded Packet Processing

Develop a concurrent packet processing architecture using POSIX threads.

Planned concepts include:

- Producer-consumer architecture.
- Thread synchronization.
- Mutexes.
- Condition variables.
- Thread-safe packet queues.
- Race condition prevention.
- Graceful application termination.

### Intrusion Detection Engine

Develop a lightweight rule-based detection engine to identify abnormal network communication.

Planned detection capabilities include:

- Unusual packet transmission rates.
- Suspicious connection patterns.
- Unauthorized IP communication.
- Unexpected access to monitored services.
- Abnormal industrial protocol requests.

### Intrusion Prevention Engine

Integrate Linux firewall functionality to take preventive actions based on detected security events.

Planned functionality includes:

- Configurable security rules.
- Temporary blocking of unauthorized communication.
- Security event logging.
- Controlled removal of blocking rules.
- Monitoring-only mode before enabling prevention.

### FreeRTOS Security Supervisor

Develop a microcontroller-based security supervisor using FreeRTOS.

Planned RTOS concepts include:

- Task creation and scheduling.
- Task priorities.
- Inter-task communication.
- Queues.
- Semaphores and mutexes.
- Software timers.
- Watchdog monitoring.
- Priority-based security event processing.

Proposed tasks:

| Task | Responsibility |
|---|---|
| Communication Task | Receive security events from Linux |
| Security Event Task | Process incoming security events |
| Health Monitor Task | Monitor system heartbeat |
| Alert Task | Generate visual or audible alerts |
| Watchdog Task | Supervise firmware operation |

### Industrial Protocol Monitoring

Implement Modbus TCP protocol analysis in an isolated industrial network simulation.

The application will explore:

- Modbus TCP communication.
- Client-server architecture.
- MBAP header analysis.
- Function code identification.
- Request validation.
- Detection of unexpected industrial communication.

### Embedded Linux Deployment

After validating the application on Ubuntu, the project will move toward a custom Embedded Linux environment using Buildroot.

This stage will include:

- Cross-compilation.
- Linux kernel configuration.
- Root filesystem generation.
- Application integration.
- Automatic application startup.
- Resource utilization analysis.
- Embedded platform deployment.

---

## 15. Potential Industrial Applications

NetGuard-RT is designed as an educational prototype exploring technologies used in industrial cybersecurity.

Potential application areas include:

### Industrial Automation

Monitoring communication between industrial controllers, gateways and automation systems.

### SCADA Systems

Observing network communication and identifying unexpected traffic patterns.

### Industrial IoT Gateways

Providing lightweight network monitoring capabilities for connected embedded devices.

### Smart Manufacturing

Monitoring communication between machines, production systems and industrial monitoring platforms.

### Embedded Network Security

Exploring security monitoring solutions for resource-constrained embedded platforms.

### Remote Monitoring Systems

Identifying unexpected communication patterns in connected monitoring applications.

Actual industrial deployment would require additional security validation, reliability testing, safety considerations and compatibility with existing infrastructure.

---

## 16. Development Roadmap

### Phase 1 — Linux and Network Fundamentals

- [x] Ubuntu development environment setup
- [x] Linux networking commands
- [x] Initial packet capturing using tcpdump
- [x] Network interface discovery using C
- [x] Custom live packet capture engine
- [x] Initial ICMP communication testing

### Phase 2 — Network Protocol Analysis

- [ ] Ethernet header parsing
- [ ] IPv4 header parsing
- [ ] TCP header parsing
- [ ] UDP header parsing
- [ ] ICMP message analysis
- [ ] Packet filtering

### Phase 3 — Linux System Programming

- [ ] POSIX thread implementation
- [ ] Producer-consumer architecture
- [ ] Thread-safe packet queue
- [ ] Synchronization mechanisms
- [ ] Security event logging

### Phase 4 — Network Security

- [ ] Rule-based intrusion detection
- [ ] Traffic rate monitoring
- [ ] Security event classification
- [ ] Linux firewall integration
- [ ] Intrusion prevention testing

### Phase 5 — FreeRTOS Integration

- [ ] Microcontroller platform selection
- [ ] FreeRTOS task implementation
- [ ] Linux-to-microcontroller communication
- [ ] Security event queue
- [ ] Heartbeat monitoring
- [ ] Watchdog and fault recovery

### Phase 6 — Industrial Communication

- [ ] Modbus TCP simulation
- [ ] Industrial protocol analysis
- [ ] Communication validation
- [ ] Industrial network security testing

### Phase 7 — Embedded Linux

- [ ] Buildroot environment setup
- [ ] Cross-compilation
- [ ] Custom Linux image generation
- [ ] Application deployment
- [ ] Performance evaluation

### Phase 8 — Final Validation

- [ ] Functional testing
- [ ] Packet processing latency measurement
- [ ] CPU and memory utilization analysis
- [ ] Packet drop analysis
- [ ] Security detection accuracy evaluation
- [ ] Final project demonstration
- [ ] Complete technical documentation

---

## 17. Current Limitations

As the project is still in its initial development stage, the current implementation has the following limitations:

- Packet capturing has only been validated using the loopback interface.
- The capture interface is currently hardcoded.
- The application captures a fixed number of packets.
- Packet contents are not yet decoded.
- Intrusion detection and prevention are not yet implemented.
- FreeRTOS integration is pending.
- Industrial protocol monitoring is pending.
- The application has not yet been deployed on dedicated embedded hardware.
- Real-time performance guarantees have not been established.

These limitations will be addressed gradually during the upcoming development stages.

---

## 18. Learning Outcomes

Through this project, I aim to develop practical knowledge in the following areas:

### Embedded Systems

- Embedded C/C++.
- Microcontroller communication.
- Real-time operating systems.
- Resource management.
- Fault monitoring.

### Linux System Programming

- Linux networking.
- Process and thread management.
- System-level programming.
- Interprocess communication.
- Synchronization.
- Cross-compilation.

### Computer Networks

- OSI and TCP/IP models.
- Ethernet communication.
- IP addressing.
- TCP, UDP and ICMP.
- Network packet encapsulation.
- Network traffic analysis.

### Network Security

- Intrusion detection concepts.
- Intrusion prevention concepts.
- Firewall rules.
- Security event monitoring.
- Industrial network security.

### Software Engineering

- Modular application development.
- Git-based version control.
- Debugging.
- Testing and validation.
- Technical documentation.

---

## 19. Development Progress

### Development Update 01 — December 2026

Completed the initial Linux development environment setup and successfully implemented two custom C applications.

The first application discovers available network interfaces, while the second captures live network packets using libpcap.

Both applications were successfully compiled and executed on Ubuntu.

The packet capture application was validated using ICMP loopback communication, capturing eight packets with an observed packet length of 98 bytes.

The next development milestone is network packet parsing, where the application will extract protocol information from captured packet data.

---

## 20. References and Learning Resources

- Linux Manual Pages: https://man7.org/linux/man-pages/
- libpcap and tcpdump: https://www.tcpdump.org/
- FreeRTOS Documentation: https://www.freertos.org/
- Buildroot Documentation: https://buildroot.org/docs.html
- Wireshark Documentation: https://www.wireshark.org/docs/
- Modbus Organization: https://www.modbus.org/
- Netfilter Project: https://www.netfilter.org/
- Git Documentation: https://git-scm.com/doc

---

## 21. Author

**Swapnali Rathod**

Electronics and Telecommunication Engineering  
Pune Institute of Computer Technology (PICT), Pune

Areas of Interest:

Embedded Systems | Firmware Development | Embedded Linux | RTOS | Computer Networks | Industrial Automation | Cybersecurity

---

## 22. Disclaimer

NetGuard-RT is an independent educational and experimental project developed to gain practical knowledge of embedded systems, Linux system programming, computer networks and industrial cybersecurity.

All network security experiments are intended to be performed in authorized and controlled test environments.

The current implementation is not a production-ready industrial security solution.

---

