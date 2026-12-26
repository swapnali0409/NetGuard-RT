# Module 14 - Linux Kernel Programming and Device Driver Integration

**Project:** NetGuard-RT  
**Date:** 26 December 2026  
**Status:** Core prototype implemented and verified; boundary and failure tests still need recorded results.

## Objective

Learn Linux kernel programming by building progressively more capable virtual character devices. Integrate the final driver into NetGuard-RT so detected security alerts can optionally be sent to a kernel-resident FIFO, without replacing the user-space packet capture, IDS, IPS or STM32 notification modules.

## Environment

| Parameter | Verified configuration |
|---|---|
| Host environment | Ubuntu 24.04 LTS in VirtualBox |
| Architecture | x86-64 |
| Running kernel | 6.17.0-20-generic |
| Compiler / build | GCC 13.3.0 / GNU Make 4.3 |
| Kernel headers | `/lib/modules/$(uname -r)/build` |
| Device node | `/dev/netguard_events`, mode 0600 |
| Kernel FIFO | Eight records, 128 bytes per payload |
| Integration switch | `NETGUARD_KERNEL_EVENTS=1` (disabled by default) |

## Submodules

| Submodule | Work performed | Evidence |
|---|---|---|
| 14.1 | Inspected kernel version, loaded modules, headers and environment | Verified |
| 14.2 | Implemented a hello-world loadable kernel module | Built and loaded |
| 14.3 | Learned Kbuild, module metadata, insertion and removal | Verified in Ubuntu |
| 14.4 | Added validated module parameter and sysfs inspection | Value 20 read successfully |
| 14.5 | Registered a read-only misc character device | Device responded with status |
| 14.6 | Used open/read/write/close, strace and user/kernel copying | Verified 39-byte read and 36-byte write |
| 14.7 | Implemented a mutex-protected bounded circular FIFO | Three records read in order; queue empty afterward |
| 14.8 | Added optional kernel event publisher to modular NetGuard-RT | Synthetic IDS alert received in kernel FIFO; logs intact |
| 14.9 | Compiled driver from project tree and prepared reliability checks | Independent build passed; boundary results pending |

## Architecture

```text
Network capture -> protocol parser -> IDS -> IPS
                                      |
                                  log_alert()
                                      |
                    +-----------------+------------------+
                    |                 |                  |
              Security log      STM32 notification   Optional publisher
                                                        |
                                                  open/write/close
============================== user/kernel boundary =========================
                                                        |
                                               /dev/netguard_events
                                                        |
                                               mutex + bounded FIFO
============================== user/kernel boundary =========================
                                                        |
                                                  read / local monitor
```

The user-space application owns detection rules. The character driver only stores and serves event records. The FIFO is volatile and reading drains it. In the integration test, the UART notification was mocked and IPS blocking was simulated.

## Important files

- `kernel_module/netguard_fifo.c` and `kernel_module/Makefile`: standalone external kernel module.
- `linux_engine/src/kernel_event.c` and `linux_engine/include/kernel_event.h`: optional application-to-driver bridge.
- `linux_engine/src/logger.c`: calls the publisher from `log_alert()`; existing prevention logging remains unchanged.
- `linux_engine/tests/kernel_integration_test.c`: isolated synthetic test with mocked UART.

## Build and test commands

Run in the dedicated Ubuntu VM. Build with compatible kernel headers; no kernel module or executable build products should be committed.

```bash
cd ~/NetGuard-RT/kernel_module
make -C /lib/modules/$(uname -r)/build M="$PWD" modules
modinfo ./netguard_fifo.ko
# Load if not already loaded:
sudo insmod ./netguard_fifo.ko
ls -l /dev/netguard_events

cd ~/NetGuard-RT/linux_engine
make
gcc -Wall -Wextra -Iinclude tests/kernel_integration_test.c \
    src/ids.c src/ips.c src/logger.c src/kernel_event.c \
    src/firewall.c -o build/kernel_integration_test -pthread

test_dir=$(mktemp -d)
test_bin="$PWD/build/kernel_integration_test"
(cd "$test_dir" && sudo env NETGUARD_KERNEL_EVENTS=1 "$test_bin")
sudo cat /dev/netguard_events
sudo cat "$test_dir/security_alerts.log"
sudo cat "$test_dir/prevention_events.log"
```

The test uses a documentation IP and synthetic flags; it does not transmit attack traffic. Opening the root-only device requires appropriate privileges. Do not make it world-writable. Unload the lab module after use with `sudo rmmod netguard_fifo`.

## Observed output

Actual integration output supplied on 26 Dec 2026:

```text
===== KERNEL INTEGRATION TEST =====
[ALERT] Suspicious SYN + FIN
[MOCK UART] Suspicious SYN+FIN | 198.51.100.10
[KERNEL] Security event queued
[IPS] Simulated block: 198.51.100.10
===== TEST COMPLETED =====

$ sudo cat /dev/netguard_events
[ALERT] Suspicious SYN+FIN | Source: 198.51.100.10
```

Actual existing logs from the same test:

```text
[2026-12-26 13:25:09] [ALERT] Suspicious SYN+FIN | Source: 198.51.100.10
[2026-12-26 13:25:09] [IPS] SIMULATED BLOCK | IP: 198.51.100.10
```

The standalone project kernel module compiled successfully and was listed as 347K. GCC reported a compiler package revision difference (both GCC 13.3.0) and optional BTF generation was skipped because vmlinux was unavailable. The earlier learning copy worked on this kernel. The newly copied build has not been separately loaded and tested in the supplied output.

## Reliability checklist

| Test | Expected or observed result | Status |
|---|---|---|
| FIFO ordering | Three synthetic records read in order | PASS |
| FIFO drain | Next read produces no output | PASS |
| IDS alert delivery | Event returned by kernel device | PASS |
| Existing logger and mock UART | Existing outputs remain functional | PASS |
| Independent build | Driver builds from main project source | PASS |
| Integration disabled | No event queued; normal app continues | Pending evidence |
| Queue overflow | Ninth event rejected with ENOSPC; previous events preserved | Pending evidence |
| Oversized message | Input over 128 bytes rejected with EMSGSIZE | Pending evidence |
| Driver unavailable | Device error without application termination | Pending evidence |
| Concurrency and performance | No race/corruption under tested loads; measured latency | Not tested |

## Advantages, applications and limitations

- **Advantages:** modular integration; bounded storage; explicit communication API; synchronization of shared data; optional feature switch; independently buildable source.
- **Applications:** local diagnostics, educational kernel-to-user communication, experimental monitoring of application-generated events.
- **Limitations:** finite volatile queue; destructive reads; no notification/wait/poll API; no verified real-time latency; root-only device in the lab; boundary and stress results outstanding. Not tested on physical embedded Linux hardware or the Buildroot image. Actual STM32 and firewall operation with the new path are not verified.
- **Comparison:** a persistent user-space log is simpler for long-term event storage, while Linux offers established kernel FIFO mechanisms such as kfifo. This educational driver demonstrates explicit head/tail management and character-device callbacks; it is not demonstrated to be faster or safer than established IPC or commercial IDS/IPS products.

## Learning outcomes

- Kernel architecture, Kbuild, LKM lifecycle, module parameters and sysfs.
- Character-device registration, file operations and safe copying across the privilege boundary.
- Circular FIFO, mutex synchronization and fixed-capacity/error handling.
- Reuse of Linux system calls and modular separation of kernel and user-space components.

## Next steps

1. Record boundary tests and failure behavior.
2. Add a reader lifecycle, drop counters and concurrency/performance tests if the driver is retained.
3. Document root-only lab permissions and consider a least-privilege access design before wider deployment.
4. Validate complete integration on the target environment and physical hardware.
5. Continue Module 15: advanced industrial protocol security.
