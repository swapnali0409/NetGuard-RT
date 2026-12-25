# Module 8 - Intrusion Prevention System (IPS) and Lab Firewall Integration

## Objective
Extend IDS alerts with temporary response actions while avoiding unintended changes to the host network.

## Source files
- [ips_engine.c](../linux_engine/ips_engine.c)
- [firewall.c](../linux_engine/firewall.c)
- [firewall.h](../linux_engine/firewall.h)
- [expiration_thread_test.c](../linux_engine/expiration_thread_test.c)
- [allowlist_test.c](../linux_engine/allowlist_test.c)
- [icmp_source_test.c](../linux_engine/icmp_source_test.c)

## Implementation
- Added an in-memory blocklist, duplicate-entry checks and a protected-IP allowlist.
- Validated IPv4 addresses before simulated blocking.
- Implemented a 10-second simulated block duration and automatic cleanup by an expiration thread.
- Improved ICMP counting to track each source separately.
- Recorded prevention actions in `prevention_events.log`.
- Created an isolated network namespace lab using a virtual Ethernet pair.
- Tested nftables timeout sets separately from the host firewall.
- Implemented a restricted lab firewall helper using `fork()`, `execl()` and `waitpid()`. It allows enforcement only for the designated lab address.

## Important commands and concepts
`ip netns list`, `ip link`, `nft list ruleset`, `tail`, `grep`, timeouts, allowlists, mutex-protected shared state and process exit status.

## Verified results
- Simulated blocks and unblocks recorded for test IPs.
- Automatic expiration produced unblocks after the configured duration.
- Isolated nftables test: four ping packets were dropped during a temporary block; normal ping connectivity returned after expiry.
- C firewall communication test passed.

## Limitations
Ordinary detection-triggered blocking remains simulated in the engine. Real nftables enforcement is restricted to the designated isolated lab and must not be applied to arbitrary networks. This is not an inline production IPS.

## Status
Completed as a simulated IPS with separate controlled firewall validation.
