# Module 16 — Hybrid Industrial Network Testbench

**Project:** NetGuard-RT  
**Date:** 26 December 2026  
**Branch:** `phase2/modular-architecture`  
**Starting commit:** `eeba251` (Module 15)  
**Status:** Live loopback traffic, physical STM32 alert reception and kernel FIFO publication verified.

## Objective

Validate the advanced Modbus policy engine from Module 15 with real TCP traffic from a virtual PLC/SCADA pair, and demonstrate that a live security event reaches the Linux logger, custom kernel character driver and physical STM32/FreeRTOS firmware. The PLC is simulated; this is a hybrid laboratory testbench, not a physical industrial Ethernet deployment.

## Testbench architecture

```text
 Python SCADA client <--- Modbus TCP ---> Python virtual PLC
                  IPv4 loopback: 127.0.0.1:1502
                             |
                         libpcap
                             v
                    NetGuard-RT engine
                 Frame / validation / policy
                             |
                     Security event
                 /           |           \
       Linux alert file   Kernel FIFO   UART via ST-LINK
                         /dev/netguard_    /dev/ttyACM0
                              events         |
                                          STM32F446RE
                                             |
                                          FreeRTOS
                                    Security event report

 IPS: loopback is protected; no actual block applied.
```

## 16.1 — Hardware and software verification

| Component | Verified configuration |
|---|---|
| Host development environment | Windows laptop and Ubuntu VirtualBox guest |
| Physical controller | NUCLEO-F446RE with ST-LINK/V2.1 |
| USB device | STMicroelectronics, ID 0483:374b |
| Serial character device | /dev/ttyACM0 |
| Serial access | User in dialout group |
| Linux guest kernel | 6.17.0-20-generic |
| Application | linux_engine/build/netguard |
| Modbus simulation | tests/modbus/modbus_server.py, modbus_client.py |
| Kernel driver | kernel_module/netguard_fifo.ko |
| UART configuration | 115200 baud, 8 data bits, no parity, 1 stop bit |

The Git working tree and remote branch were synchronized at the start. No firmware or application source changes were needed for this integration test.

**Verification commands:**

```bash
cd ~/NetGuard-RT
git status -sb
git log -1 --oneline
lsusb
ls -l /dev/ttyACM*
groups
ls tests/modbus/
ls linux_engine/build/netguard
```

**Observed evidence:**

```text
eeba251 Complete Module 15 advanced Modbus security and integration testing
ID 0483:374b STMicroelectronics ST-LINK/V2.1
crw-rw---- 1 root dialout 166, 0 ... /dev/ttyACM0
```

## 16.2 — Controlled loopback configuration

| Parameter | Value |
|---|---|
| Capture interface | lo |
| PLC and SCADA IPv4 address | 127.0.0.1 |
| Laboratory Modbus TCP port | 1502 |
| Trusted Modbus Unit ID | 1 |
| Approved function | 0x03 (Read Holding Registers) |
| Authorized protocol register addresses | 0–3 |
| Demonstration rate threshold | 10 requests per 1,000 ms |

The server binds specifically to loopback rather than accepting connections on external interfaces. Both applications operate inside the same VM.

```bash
ip -br addr show lo
ip route get 127.0.0.1
ping -c 3 127.0.0.1
ss -ltnp 'sport = :1502'
```

**Observed output:**

```text
lo    UNKNOWN    127.0.0.1/8 ::1/128
local 127.0.0.1 dev lo src 127.0.0.1 uid 1000
3 packets transmitted, 3 received, 0% packet loss
rtt min/avg/max/mdev = 0.036/0.154/0.379/0.159 ms
```

The ping statistics measure loopback ICMP round-trip time, not NetGuard detection latency or industrial Ethernet performance.

## 16.3 — Start the virtual PLC and SCADA client

**Terminal 1 — Virtual PLC server:**

```bash
cd ~/NetGuard-RT/tests/modbus
source ~/modbus_env/bin/activate
python modbus_server.py
```

```text
NetGuard-RT Virtual PLC Started
IP Address: 127.0.0.1
Port: 1502
```

**Terminal 2 — Confirm listening socket:**

```bash
ss -ltnp 'sport = :1502'
```

Observed listener: 127.0.0.1:1502, owned by Python.

**Terminal 3 — SCADA client:**

```bash
cd ~/NetGuard-RT/tests/modbus
source ~/modbus_env/bin/activate
python modbus_client.py
```

| Zero-based protocol address | Simulated process parameter | Read value |
|---:|---|---:|
| 0 | Temperature | 25 °C |
| 1 | Humidity | 60% |
| 2 | Motor speed | 1500 RPM |
| 3 | Current | 12 mA |

These are simulated data values and are not readings from physical industrial sensors.

## 16.4 — Live traffic monitoring

**Terminal 2 — NetGuard capture:**

```bash
cd ~/NetGuard-RT/linux_engine
sudo env NETGUARD_KERNEL_EVENTS=0 stdbuf -oL -eL ./build/netguard "tcp port 1502" | tee /tmp/netguard_module16_live.log
```

Run the normal SCADA client again from Terminal 3.

**Observed TCP request:**

```text
Payload Length: 12 bytes
[MODBUS] Industrial Traffic Detected
Transaction ID: 1
Protocol ID: 0
Length: 6
Unit ID: 1
Function Code: 0x03
Operation: Read Holding Registers
Start Address: 0
Register Quantity: 4
[SECURITY] Authorized register access
```

**Observed TCP response:**

```text
Payload Length: 17 bytes
Function Code: 0x03
Register Values:
Register 0: 25
Register 1: 60
Register 2: 1500
Register 3: 12
```

The capture also showed a TCP handshake (SYN, SYN ACK, ACK) and orderly connection termination. The authorized request was accepted by the policy and no security alert was observed for that request.

## 16.5 — Physical STM32/FreeRTOS UART verification

**Terminal 4 — Serial monitor:**

```bash
stty -F /dev/ttyACM0 115200 cs8 -cstopb -parenb -crtscts raw -echo
cat /dev/ttyACM0 | tee /tmp/netguard_module16_stm32.log
```

**Terminal 3 — Direct diagnostic event (separate from live detection):**

```bash
printf '5,127.0.0.1\n' > /dev/ttyACM0
```

**Observed STM32 output:**

```text
===== SECURITY EVENT =====
Attack Type : Modbus Policy Violation
Severity    : HIGH
Source IP   : 127.0.0.1
Timestamp   : 708299 ms
```

| Health parameter | Observed result |
|---|---|
| UART task | OK |
| Security task | OK |
| LED task | OK |
| System tasks | HEALTHY |
| Dropped bytes | 0 |
| UART errors | 25 (same value at later observation) |
| Rearm errors | 0 |
| Dropped events | 0 |
| LED drops | 0 |
| Watchdog reset | NO |
| Linux Link | DISCONNECTED (heartbeat not running) |

The UART error counter remained at 25 between firmware uptimes 643277 and 769475 ms, about 126 seconds. This confirms no additional observed UART errors over that interval, not a zero-error history. The cause of earlier errors was not established. The direct test confirmed functioning serial communication independently of the Linux detection path.

## 16.6 — End-to-end live security event validation

### Test A — Unauthorized read in the local virtual PLC

A read of register address 4 is outside the monitoring policy, which permits only 0–3. The test does not modify PLC data and targets only the local simulated PLC.

**Terminal 3:**

```bash
source ~/modbus_env/bin/activate
python - <<'PY'
from pymodbus.client import ModbusTcpClient

client = ModbusTcpClient("127.0.0.1", port=1502)
try:
    if client.connect():
        result = client.read_holding_registers(
            address=4, count=1, slave=1
        )
        print(result)
    else:
        print("Connection failed")
finally:
    client.close()
PY
```

**Linux detection:**

```text
Start Address: 4
[ALERT] Unauthorized register access
[UART] Event 5 sent to STM32
[IPS] Protected IP: 127.0.0.1
```

**Linux security alert file:**

```text
[2026-12-26 16:59:18] [ALERT] Modbus Policy Violation | Source: 127.0.0.1
```

**Physical STM32:**

```text
===== SECURITY EVENT =====
Attack Type : Modbus Policy Violation
Severity    : HIGH
Source IP   : 127.0.0.1
Timestamp   : 878163 ms
```

The second hardware event was produced automatically by NetGuard-RT, rather than by the direct diagnostic command.

### Test B — Simultaneous kernel FIFO and STM32 delivery

The driver was not initially loaded. Its compiled kernel version matched the running guest kernel. Load only the previously built NetGuard driver in the development VM.

```bash
cd ~/NetGuard-RT
uname -r
modinfo -F vermagic kernel_module/netguard_fifo.ko
sudo insmod kernel_module/netguard_fifo.ko
lsmod | grep netguard_fifo
ls -l /dev/netguard_events
```

**Observed driver registration:**

```text
6.17.0-20-generic
6.17.0-20-generic SMP preempt mod_unload modversions
netguard_fifo          16384  0
crw------- 1 root root 10, 263 ... /dev/netguard_events
```

Stop the earlier NetGuard capture using Ctrl+C in Terminal 2, then restart with optional kernel publication enabled:

```bash
cd ~/NetGuard-RT/linux_engine
sudo env NETGUARD_KERNEL_EVENTS=1 stdbuf -oL -eL ./build/netguard "tcp port 1502" | tee /tmp/netguard_module16_full.log
```

Repeat Test A on the same virtual PLC.

**Observed Linux output:**

```text
[ALERT] Unauthorized register access
[UART] Event 5 sent to STM32
[KERNEL] Security event queued
[IPS] Protected IP: 127.0.0.1
```

**Observed kernel FIFO read:**

```bash
sudo cat /dev/netguard_events
```

```text
[ALERT] Modbus Policy Violation | Source: 127.0.0.1
```

**Observed physical STM32 output:**

```text
===== SECURITY EVENT =====
Attack Type : Modbus Policy Violation
Severity    : HIGH
Source IP   : 127.0.0.1
Timestamp   : 1172821 ms
```

**Observed client response:** ReadHoldingRegistersResponse with registers=[0].

This response is important evidence of the design boundary: the unauthorized read was detected and an alert delivered, but the PLC still answered. The loopback address is protected, and the engine is a passive monitor in this test. No actual inline traffic prevention was demonstrated.

### Result matrix

| Check | Result |
|---|---|
| Physical STM32 detected by Linux | PASS |
| Loopback connectivity | PASS |
| Local virtual PLC listening | PASS |
| Legitimate SCADA values read | PASS |
| Live Modbus request and response parsing | PASS |
| Authorized register request recognized | PASS |
| Direct diagnostic UART event received | PASS |
| Live out-of-policy read detected | PASS |
| Timestamped Linux alert written | PASS |
| Automatic physical STM32 event delivery | PASS |
| Custom kernel FIFO registered and readable | PASS |
| Live alert published to kernel FIFO with UART enabled | PASS |
| Actual inline block of unauthorized read | Not demonstrated |
| Heartbeat reconnection and prolonged UART stress | Not tested in this module |
| Physical PLC or Ethernet deployment | Not tested |

## 16.7 — Documentation, cleanup and reproducibility

The testbench uses four terminals:

| Terminal | Role |
|---|---|
| 1 | Python virtual PLC server |
| 2 | NetGuard Linux engine and capture output |
| 3 | Python SCADA client, diagnostics and FIFO reads |
| 4 | Physical STM32 serial monitor |

Useful diagnostic commands:

```bash
grep -E 'ALERT|UART|KERNEL|Protected IP' /tmp/netguard_module16_full.log
grep -A 4 '===== SECURITY EVENT =====' /tmp/netguard_module16_stm32.log | tail -n 5
tail -n 5 ~/NetGuard-RT/linux_engine/security_alerts.log
```

When finished, stop NetGuard, the virtual PLC and serial monitor using Ctrl+C in their respective terminals. After NetGuard is stopped, unload the custom driver if no longer needed:

```bash
sudo rmmod netguard_fifo
```

The custom FIFO is volatile and reading it consumes queued events. The serial event timestamps are MCU uptime values, whereas the Linux security log contains wall-clock time. They cannot be subtracted directly to measure end-to-end latency. The temporary logs and the generated kernel binary should not be included in the documentation commit.

## Comparison with previous module

| Feature | Module 15 | Module 16 |
|---|---|---|
| Traffic source | Synthetic inputs and software tests | Live local TCP traffic from running client/server |
| UART | Mock notification in final integration tests | Physical STM32 over USB virtual serial |
| Kernel FIFO | Optional path disabled in advanced tests | Actual custom driver enabled and read |
| PLC | Virtual/test input | Running virtual PLC |
| Prevention | Simulated | Protected loopback; no enforcement |
| Evidence | Deterministic test results | Real packet traces and hardware event reports |

## Advantages and potential applications

- Validates the software-to-hardware event path in a repeatable environment without modifying industrial equipment.
- Provides observable, timestamped events for exhibition demonstrations and debugging.
- Demonstrates integration of Linux networking, system programming, kernel device interfaces, UART and FreeRTOS.
- Can serve as a foundation for industrial monitoring gateways and PLC/SCADA security research on isolated, authorized testbeds.

## Limitations and next steps

- No physical PLC, real process sensors or external industrial Ethernet link was tested.
- The current monitor cannot guarantee prevention of disallowed commands; the test confirmed the PLC returned data.
- TCP stream reassembly, retransmission handling and full Modbus function validation remain limitations.
- IP/Unit ID allowlisting is not cryptographic authentication.
- The FIFO is bounded and not persistent; no sustained throughput, latency or queue-overflow benchmarking was performed here.
- UART error history was nonzero; prolonged communication stress testing and heartbeat behavior remain to be evaluated.
- No certified hard real-time, safety or production performance claim is made.
- Module 17: build a live monitoring dashboard using verified security event and health data.

## Interview explanation

“I created a hybrid industrial testbench using a Python virtual Modbus PLC and SCADA client on Ubuntu, connected to my physical STM32 running FreeRTOS. NetGuard captured the live TCP packets with libpcap, authorized the normal reads and detected an out-of-policy register read. It then published the alert to the Linux log, my custom kernel FIFO driver and the STM32 via UART. I verified the physical hardware event and the kernel device output. This is a validated monitoring and alerting prototype, not an inline industrial firewall.”

