# Module 13 - Modular Architecture and Optimization

## Objective

Improve code maintainability, build automation,
memory-copy efficiency and testability.

## Improvements

- Separated capture, parser, IDS and IPS modules.
- Centralized configuration and logging.
- Modularized Modbus inspection and UART notification.
- Implemented Makefile-based incremental compilation.
- Optimized packet copying using memcpy.
- Created a separate GCC -O2 optimized build.
- Added automated regression tests with mock UART.

## Verified Results

- Original main engine: 1023 lines.
- Modular main.c: 104 lines.
- Normal text size: 21530 bytes.
- Optimized text size: 19827 bytes.
- Text size reduction: 7.91%.
- Live ICMP capture: 100 packets processed.
- Integration tests: 5/5 passed.
- Security alerts recorded: 4.
- Simulated prevention events recorded: 4.
- Test exit status: 0.

## Limitations

- Performance latency and CPU usage not yet benchmarked.
- Hardware UART and actual firewall enforcement require
  separate regression testing.
- Buildroot integration of the modular engine is pending.

## Status

Implementation and software regression milestone completed.

## Experimental results and validation

### Optimized build and regression testing

**Recorded terminal output — 25 December 2026.**

```text
$ size build/netguard build/optimized/netguard
   text    data     bss     dec     hex filename
  21530    1044  671392  693966   a96ce build/netguard
  19827    1020  671368  692215   a8ff7 build/optimized/netguard
```

| Measured quantity | Result |
| --- | --- |
| Original engine length | 1023 lines |
| Modular main.c length | 104 lines |
| Text-section reduction with -O2 | 7.91% |
| Live ICMP packets processed | 100 |
| Capture process exit status | 0 |
| Synthetic regression tests | 5/5 passed |

Recorded excerpts from the final smoke test (mock UART, simulated prevention):

```text
[PASS] TCP detection
[PASS] Port scan detection
[PASS] ICMP detection
[PASS] Modbus read allowed
[PASS] Modbus violation detected

===== ALL 5 TESTS PASSED =====
Test exit status: 0
```

**Observation:** The build optimization reduced the text section and the selected software regressions passed. Total memory usage, processing latency, CPU usage, physical UART and actual firewall performance require separate measurements.
