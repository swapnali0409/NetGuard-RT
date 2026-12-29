# Module 20: Security Hardening and Secure Execution

## 1. Objective

Improve the security and reliability of the NetGuard-RT Linux
engine through input validation, compiler hardening, graceful
process termination, least-privilege execution and regression tests.

## 2. Command-Line Validation

The engine validates command-line arguments before initializing
network capture or background threads.

Supported behavior:

- --help displays usage information and returns status 0.
- Empty BPF filter expressions are rejected.
- Filter expressions exceeding 4096 characters are rejected.
- Unexpected additional arguments are rejected.
- Invalid command-line input returns status 2.

All four command-line validation tests passed.

## 3. Packet Parser Hardening

The existing parser validates Ethernet, IPv4, TCP, UDP and ICMP
header boundaries.

Additional defensive checks reject:

- NULL packet pointers.
- Declared packet lengths exceeding the allocated packet buffer.

Fragmented IPv4 packets remain outside the supported
transport-layer inspection scope.

## 4. Compiler and Linker Hardening

The Makefile enables:

| Option | Purpose |
|---|---|
| -O2 | Compiler optimization |
| -fstack-protector-strong | Stack canary instrumentation |
| -D_FORTIFY_SOURCE=2 | Fortified standard library operations |
| -fPIE and -pie | Position-independent executable |
| -Wl,-z,relro,-z,now | Full RELRO and immediate symbol resolution |
| -Wl,-z,noexecstack | Non-executable stack |

The engine compiled successfully without reported warnings.

Executable verification using readelf and nm confirmed:

- Position-independent executable.
- Non-executable stack.
- GNU_RELRO segment.
- BIND_NOW.
- Stack canary instrumentation.
- Fortified library function references.

These mechanisms reduce certain exploitation risks but do not
guarantee vulnerability-free software.

## 5. Graceful Process Termination

The engine blocks SIGINT and SIGTERM before creating worker
threads.

A dedicated signal thread uses sigtimedwait() to receive
termination requests.

Shutdown sequence:

1. Receive SIGINT or SIGTERM.
2. Set the capture stop request.
3. Interrupt the libpcap capture loop using pcap_breakloop().
4. Wake a producer waiting on a full packet queue.
5. Drain packets already accepted into the analysis queue.
6. Join background threads.
7. Stop serial notification and expiration processing.
8. Publish final performance telemetry.
9. Release synchronization resources and exit.

A shutdown-discarded counter records callbacks that are not
enqueued because shutdown has been requested.

### 5.1 Idle SIGTERM Test

| Parameter | Result |
|---|---|
| Packets received | 0 |
| Packets processed | 0 |
| Queue depth at exit | 0 |
| Final telemetry state | stopped |
| Exit status | 0 |

### 5.2 SIGINT During Local UDP Traffic

The queue capacity was restricted to one packet to exercise
producer-consumer contention.

| Parameter | Result |
|---|---|
| Local UDP packets generated | 2789 |
| Capture callbacks received | 1896 |
| Packets processed | 1896 |
| Shutdown-discarded packets | 0 |
| Queue peak | 1/1 |
| Queue-full waits | 1466 |
| Reported PCAP drops | 0 |
| Final queue depth | 0 |
| Final telemetry state | stopped |
| Exit status | 0 |

The generator continued sending beyond the capture shutdown point.
Generated traffic and captured packet counts therefore differ.

These results verify the tested shutdown scenarios but do not
establish a guaranteed upper bound on shutdown latency.

## 6. Least-Privilege Execution

A restricted Linux capability experiment was performed using
a temporary root-owned copy of the NetGuard-RT executable.

The copy was not writable by the development user and was
granted only CAP_NET_RAW.

| Parameter | Observed result |
|---|---|
| Real UID | 1000 |
| Effective UID | 1000 |
| Permitted capability mask | 0000000000002000 |
| Effective capability mask | 0000000000002000 |
| Packets received | 20 |
| Packets processed | 20 |
| Reported PCAP drops | 0 |
| Exit status | 0 |

The original executable had no file capabilities.

Running the original engine without elevated privileges correctly
failed to open the packet capture socket and returned status 1.

The temporary capability-enabled executable was removed after
validation.

CAP_NET_ADMIN was not granted. Kernel FIFO access and actual
firewall enforcement were outside this experiment.

## 7. Security Testing

A synthetic packet parser test was implemented in:

    linux_engine/tests/parser_bounds_test.c

The test is compiled with AddressSanitizer and
UndefinedBehaviorSanitizer.

Results:

- Test cases passed: 18.
- Test cases failed: 0.
- No sanitizer errors were reported.
- Exit status: 0.

Detection callbacks are mocked to avoid external side effects.
The tests exercise selected parser boundaries and callback
behavior rather than exhaustive protocol validation.

## 8. Automated Regression Testing

A reusable regression script was added:

    linux_engine/tests/run_security_regression.sh

Execute from the Linux engine directory:

    bash tests/run_security_regression.sh

The script recompiles and executes:

1. Modbus validation tests.
2. Advanced Modbus policy tests.
3. Trusted device tests.
4. Modbus rate monitoring tests.
5. Modbus frame handling tests.
6. Modular smoke tests.
7. Advanced Modbus integration tests.
8. Sanitized packet parser tests.

The advanced integration test uses the linker option
--wrap=clock_gettime for controlled clock behavior.

Each test runs in an isolated working directory.

Final results:

- Test suites passed: 8.
- Failed suites: 0.

Regression logs are stored under:

    linux_engine/build/security_regression/

## 9. Limitations

- Validation was performed in a local Ubuntu VirtualBox environment.
- Physical STM32 and kernel-driver regression tests were not included.
- Actual firewall enforcement was not included in the capability test.
- Shutdown with unresponsive UART hardware remains unverified.
- Exhaustive fuzz testing and production security certification
  have not been performed.
- Compiler optimization changes mean earlier Module 19 performance
  measurements should not be treated as new Module 20 measurements.

## 10. Status

Module 20 implementation and Linux-only security validation completed.
