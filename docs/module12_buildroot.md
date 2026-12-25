# Module 12 - Embedded Linux Deployment

## Objective
Deploy NetGuard-RT on a customized embedded Linux OS.

## Configuration
- Buildroot: 2025.02.1
- Architecture: x86-64
- Toolchain: Bootlin GCC 14.2.0
- C Library: glibc
- Hostname: netguard-rt
- BusyBox enabled
- libpcap: 1.10.5
- tcpdump: 4.99.5
- Testing platform: QEMU

## Generated Outputs
- Linux kernel: bzImage (6 MB)
- Root filesystem: rootfs.ext2 (60 MB)
- Application executable: 35.4 KB

## Verified Results
- Customized Linux boot successful
- Application cross-compilation successful
- Application deployment successful
- Live ICMP packet capture and parsing successful
- Application installed at /usr/bin/netguard
- Installation persistence after reboot verified
- Three ICMP requests and replies captured after reboot
- Ping test reported zero packet loss

## Current Limitations
- Testing performed in a virtual environment
- Physical embedded Linux hardware deployment pending
- Full firewall and STM32 integration inside QEMU pending
- Automatic application inclusion in new Buildroot images pending
- Industrial performance benchmarking pending

## Status
Basic embedded Linux deployment milestone completed.

## Experimental results and validation

### Buildroot toolchain and QEMU deployment

![Original terminal showing Buildroot target compiler version and generated ELF executable](evidence/12-buildroot-cross-compile.webp)

*Original terminal screenshot, 23 December 2026.*

Recorded generated artifacts:

| Artifact | Observed size / result |
| --- | --- |
| bzImage | 6.0 MB |
| rootfs.ext2 | 60 MB |
| netguard executable inside QEMU | 35.4 KB |

Recorded terminal output after reboot:

```text
Welcome to NetGuard-RT
netguard-rt login: root
# ls -lh /usr/bin/netguard
-rwxr-xr-x    1 root     root       35.4K Dec 23 16:23 /usr/bin/netguard
# netguard "icmp" &
# ===== NetGuard-RT Engine =====
[IPS] Expiration thread started
BPF filter applied successfully
Filter: icmp
Capture thread started
```

```text
3 packets transmitted, 3 packets received, 0% packet loss
```

**Observation:** The target executable was built with the Buildroot toolchain and ran on the customized QEMU guest. The application remained installed through a reboot of the existing guest filesystem; automatic inclusion in a newly generated image and physical embedded deployment are pending.
