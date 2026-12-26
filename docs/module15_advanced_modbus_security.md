# Module 15 — Advanced Industrial Protocol Security

**Project:** NetGuard-RT  
**Date:** 26 December 2026  
**Development branch:** `phase2/modular-architecture`  
**Environment:** Ubuntu Linux (VirtualBox), GCC, Make, libpcap, local virtual PLC

## Objective

Extend the basic Modbus TCP monitoring introduced in Module 11 with structured validation, a restrictive register-access policy, trusted client checks, request rate monitoring and handling of multiple complete frames in one captured TCP payload. Preserve the modular architecture from Module 13 and the optional kernel event interface from Module 14.

## 15.1 — Review the existing Modbus engine

- The earlier engine parsed Modbus TCP messages on port 1502 (a local laboratory port).
- It recognized function codes and distinguished client requests from PLC responses.
- Its initial policy allowed read functions and flagged write functions.
- It did not yet check allowed register ranges, trusted client/Unit ID combinations or request rate.
- The original implementation assumed a single complete Modbus message per TCP payload.

## 15.2 — Centralized message validation

**Files:** `include/modbus.h`, `src/modbus.c`, `tests/modbus_validation_test.c`

The Modbus Application Protocol (MBAP) header contains transaction ID, protocol ID, length and Unit ID. The function code starts the protocol data unit (PDU).

| Field or condition | Validation |
|---|---|
| Protocol ID | Must be 0 |
| MBAP length | 2–254 bytes |
| Complete ADU size | MBAP length + 6 |
| Supported read request size | 12 bytes |
| Read register quantity (0x03/0x04) | 1–125 |
| Read bit quantity (0x01/0x02) | 1–2,000 |
| Address range | Start + quantity must not exceed 65,536 |

The validation API distinguishes valid, incomplete/uncertain, invalid-header and invalid-request cases. It prevents reading fixed fields outside the available payload. This is not exhaustive validation of every Modbus function or response type.

**Verified:** 10 validation tests passed, including invalid protocol ID, truncated frames, invalid lengths, quantity bounds and address overflow.

## 15.3 — Register-level access control

**Files:** `include/modbus_security.h`, `src/modbus_security.c`, `tests/modbus_advanced_policy_test.c`

The demonstration uses a restrictive allowlist rather than allowing all read operations.

| Parameter | Laboratory policy |
|---|---|
| Allowed function | 0x03 — Read Holding Registers |
| Allowed register addresses | 0–3 inclusive (zero-based protocol addresses) |
| Other functions | Denied by policy |
| Out-of-range requests | Alert |
| Invalid or uninspected messages | Not treated as approved requests |

A request for registers 0–3 is authorized, but a request starting at register 3 with quantity 2 crosses the boundary and is denied. A request for register 4 is also denied.

**Verified:** 7 advanced policy tests passed.

## 15.4 — Trusted client and Unit ID verification

**Files:** `src/modbus_security.c`, `src/modbus_inspection.c`, `tests/modbus_device_test.c`

The laboratory allowlist permits the combination `127.0.0.1` and Unit ID `1`. Both must match. Unknown source addresses or unapproved Unit IDs generate a Modbus policy violation. The approved IP is specific to the loopback testbed, not an industrial deployment configuration.

**Verified:** 5 tests passed for trusted combinations, mismatched Unit IDs, unknown addresses and invalid input.

**Important:** IP and Unit ID checks are policy filters, not cryptographic authentication.

## 15.5 — Request rate monitoring

**Files:** `include/config.h`, `include/modbus_rate.h`, `src/modbus_rate.c`, `tests/modbus_rate_test.c`

| Configuration | Value |
|---|---:|
| Request threshold | 10 requests |
| Observation window | 1,000 ms |
| Source tracking capacity | 32 IPv4 sources |

- Track validated requests from approved source/Unit ID combinations independently.
- Use monotonic time so wall-clock adjustments do not change rate measurements.
- Alert at the eleventh request in the fixed observation window.
- Suppress repeated rate alerts until the next observation window.
- Reuse expired table entries and report unavailable monitoring when the bounded table cannot accept a source.
- Rate alerts do not automatically block an IP.
- A request rate threshold is a demonstration setting, not a validated industrial operating or safety limit.

**Verified:** 9 tests passed, including source isolation, alert suppression, window reset, table capacity and expired-entry reuse.

## 15.6 — Multiple complete frames in a TCP payload

**Files:** `include/modbus_frame.h`, `src/modbus_frame.c`, `src/modbus_inspection.c`, `tests/modbus_frame_test.c`

A TCP packet can contain more than one complete Modbus Application Data Unit (ADU). The frame extraction helper examines the MBAP length and returns the length of the next complete ADU. The inspection loop advances by this length and processes successive frames.

- Complete frame: inspect and advance.
- Incomplete payload: stop safely.
- Invalid/unrecognized header: stop safely.
- Empty input: no frame to inspect.

The standalone frame test was executed according to the developer's confirmation; its full console summary was not reproduced in the conversation. The final integration test independently verified multiple-frame inspection, incomplete payload handling and invalid protocol rejection.

**Limitation:** This is payload-level framing, not TCP stream reassembly. Frames split between TCP segments are not reconstructed, and retransmissions are not deduplicated.

## 15.7 — Integration and regression tests

### Security pipeline

```text
Captured Modbus TCP payload
          |
          v
Frame extraction -> MBAP / request validation
          |
          v
Client IP + Unit ID verification
          |
          v
Request rate monitoring
          |
          v
Register / function access policy

Alert path:
  Event logger -> file log + UART + optional kernel FIFO
  Policy violation -> simulated IPS response
  Rate violation   -> alert only (no automatic block)
```

Only requests are checked against the request-specific device/rate/register policy. Responses can be parsed without triggering request-policy checks. Rate alerts are logged/notified without an automatic block; the policy path can invoke simulated IPS handling. The UART and kernel event interfaces remain separate from the parser.

### Verified results

| Test suite | Passed | Failed |
|---|---:|---:|
| Modbus validation | 10 | 0 |
| Advanced register/function policy | 7 | 0 |
| Trusted devices | 5 | 0 |
| Rate monitor | 9 | 0 |
| Modular regression | 5 | 0 |
| Advanced integration | 10 | 0 |
| **Total explicitly reported** | **46** | **0** |

The separate frame test is not included in this total because its detailed pass/fail summary was not supplied. The ten integration checks include framing checks and passed with exit status 0. The five regression tests also passed after recompilation with the new modules.

### Selected observed console evidence

Authorized read:

```text
Function Code: 0x03
Start Address: 0
Register Quantity: 4
[SECURITY] Authorized register access
[PASS] Authorized read
```

Unauthorized register:

```text
Start Address: 4
Register Quantity: 1
[ALERT] Unauthorized register access
[MOCK UART] Modbus Policy Violation | 127.0.0.1
[IPS] Protected IP: 127.0.0.1
[PASS] Unauthorized register detected
```

Multiple messages and malformed payload handling:

```text
[PASS] Multiple frames inspected
[MODBUS] Incomplete TCP payload
[PASS] Incomplete frame safely ignored
[MODBUS] Invalid or unrecognized frame
[PASS] Invalid protocol safely rejected
```

Rate alert and integration result:

```text
[MOCK UART] Modbus Request Rate Exceeded | 127.0.0.1
[PASS] Rate violation detected
[PASS] Repeated rate alert suppressed

===== TEST SUMMARY =====
Passed: 10
Failed: 0
Exit status: 0
```

The integration test uses synthetic payload arrays, a mocked UART notification function and a deterministic clock with linker wrapping. Kernel event publication is disabled in this test using `NETGUARD_KERNEL_EVENTS=0`. No physical PLC, STM32 transmission or actual firewall enforcement is verified by these results.

## 15.8 — Build and documentation

From the project repository:

```bash
cd ~/NetGuard-RT/linux_engine
make

gcc -Wall -Wextra -Iinclude \
tests/modbus_frame_test.c src/modbus_frame.c \
-o build/modbus_frame_test
./build/modbus_frame_test

gcc -Wall -Wextra -Iinclude \
tests/modbus_advanced_integration_test.c \
src/modbus.c src/modbus_security.c src/modbus_frame.c \
src/modbus_rate.c src/modbus_inspection.c src/logger.c \
src/kernel_event.c src/ips.c src/firewall.c src/ids.c \
-Wl,--wrap=clock_gettime \
-o build/modbus_advanced_integration_test -pthread

test_dir=$(mktemp -d)
test_bin="$PWD/build/modbus_advanced_integration_test"
(cd "$test_dir" && NETGUARD_KERNEL_EVENTS=0 "$test_bin")
echo "Exit status: $?"
```

- `make`: Incrementally rebuilds affected source modules.
- `-Iinclude`: Adds project header search directory.
- `-Wall -Wextra`: Enables additional compiler diagnostics.
- `-pthread`: Enables POSIX thread compilation/linking support.
- `-Wl,--wrap=clock_gettime`: Routes calls to the test's wrapper to make rate checks deterministic.
- `mktemp -d`: Isolates test-generated log files from normal project logs.

## Comparison with the earlier NetGuard-RT Modbus implementation

| Feature | Module 11 baseline | Module 15 |
|---|---|---|
| Access policy | Broad read-function allowance | Function + register-range allowlist |
| Device identity | No dedicated client/Unit ID allowlist | IP and Unit ID combination |
| Request frequency | No dedicated Modbus rate monitor | Per-source fixed-window monitoring |
| Framing | One complete ADU per payload assumed | Multiple complete ADUs per payload |
| Testing | Basic protocol and policy tests | Boundary, resource-limit, regression and integration tests |
| Enforcement | Laboratory simulated IPS | Laboratory simulated IPS retained |
| Deployment maturity | Virtual PLC prototype | More thoroughly tested virtual prototype |

## Advantages and applications

- More precise and explainable security decisions than a function-code-only policy.
- Bounded state and repeatable tests improve maintainability and help identify resource limits.
- Potential application domains include PLC/SCADA monitoring, factory automation laboratory networks and industrial gateway security prototypes.
- Register policies can be customized to the intended equipment and operational requirements, after validation on an isolated authorized test network.

## Current limitations and next steps

- Not a certified, production-ready or deterministic real-time industrial security product.
- Passive monitoring cannot guarantee that a denied command is prevented from reaching a PLC.
- No cross-segment TCP reassembly, retransmission tracking or complete Modbus response/transaction correlation.
- No cryptographic identity verification or encrypted Modbus inspection.
- Fixed laboratory allowlist and rate policy require equipment-specific configuration.
- Resource exhaustion behavior is bounded but does not guarantee coverage under sustained overload.
- Physical PLC/STM32 delivery, true inline enforcement, end-to-end latency and performance under load remain to be tested.
- Module 16 will focus on an authorized physical or hybrid industrial network testbench.

## Interview explanation

“In Module 15, I improved the basic Modbus monitoring engine by validating the MBAP header and supported read requests, checking the client IP and Unit ID, restricting register access and monitoring request rates. I also separated complete Modbus messages within a TCP payload. I tested the rules with synthetic inputs, a mock UART and a controlled clock, and all ten final integration checks passed. The current system is a laboratory prototype; actual industrial deployment requires stream reassembly, physical testing and verified prevention.”

## Status

Module 15 advanced software implementation and final integration tests completed. Documentation is ready for review and GitHub commit. Physical deployment and production-grade validation are future work.
