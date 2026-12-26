# Module 19 — Performance Benchmarking and Optimization

**Project:** NetGuard-RT  
**Platform:** Ubuntu 24.04-based VirtualBox guest, Linux kernel 6.17.0-20-generic, x86-64  
**Development branch:** `phase2/modular-architecture`  
**Validation:** 26–27 December 2026

## 1. Objective

Measure the Linux security engine's packet-processing rate, buffering behavior, resource consumption and local security alert observation latency. Compare queue limits and capture buffering timeouts using controlled loopback workloads. Extend the Flask dashboard with recorded benchmark results and live engine telemetry.

This module evaluates a laboratory prototype. It does not establish sustained maximum line-rate throughput, deterministic latency, production-grade intrusion prevention, or a hardware-certified real-time deadline.

## 2. Test environment and baseline

| Parameter | Configuration |
|---|---|
| Guest logical CPUs | 1 |
| Guest memory | 2.9 GiB |
| Available filesystem space at initial inspection | 3.9 GiB |
| Capture interface | `lo` |
| UDP benchmarking destination | 127.0.0.1:19019 |
| Virtual Modbus PLC | 127.0.0.1:1502 |
| Initial capture limit | 100 packets |
| Initial queue capacity | 10 packets |
| Initial capture buffering timeout | 1000 ms |
| Performance tools | GNU time, pidstat |
| Physical STM32 | Disconnected for Linux-only benchmarks |

The engine uses libpcap with a BPF filter, a bounded circular packet queue, a capture producer thread and an analysis consumer thread. Mutex and condition variable synchronization protects queue insertion/removal. The producer waits when the queue is full; it does not overwrite queued packets.

During benchmarking, the optional Linux heartbeat and kernel FIFO publication were disabled. Traffic was generated entirely inside the authorized local testbench. No external host or industrial controller was targeted.

## 3. Instrumentation

### 3.1 Capture and analysis counters

The capture module records:

- Packets delivered to the libpcap callback.
- Packets processed by the analysis function.
- Oversized packets rejected by the callback.
- Peak queue occupancy and occurrences of waiting for a full queue.
- Elapsed time from the first capture callback to the last completed analysis.
- Average and maximum elapsed time inside `analyze_packet()`.
- `pcap_stats` receive and drop fields when available at the end of a successful capture.

Timing uses `CLOCK_MONOTONIC`. A queue-full wait event is counted once when a packet encounters a full queue; it is not a measurement of cumulative waiting duration. The measured analysis time includes synchronous processing and any logging performed by the analysis function. It excludes the packet's earlier queue residence and is not equivalent to end-to-end alert latency.

Observed processing rate is calculated as:

```text
processed packets / elapsed seconds from first callback to final analysis
```

The rate depends on the traffic offered, libpcap buffering, VM scheduling and test duration. It is not a claim about maximum sustainable packets per second. Libpcap's reported received field is distinct from the application callback count, and the run stops after its configured number of callbacks; do not infer additional packet loss solely from the difference between these counts. A zero PCAP drop field means zero drops reported by that counter during the tested run, not absolute proof of zero loss at every layer.

### 3.2 Runtime settings

| Environment variable | Meaning | Default / bound |
|---|---|---|
| `NETGUARD_CAPTURE_COUNT` | Number of packets requested from libpcap | 100; 1–1,000,000 |
| `NETGUARD_QUEUE_LIMIT` | Effective queue capacity | 32; 1–32 |
| `NETGUARD_CAPTURE_TIMEOUT_MS` | Capture buffering timeout | 100 ms; 1–10,000 ms |
| `NETGUARD_LIVE_METRICS` | Absolute path for optional live metrics snapshot | Disabled when unset |
| `NETGUARD_HEARTBEAT` | Existing optional STM32 heartbeat worker | Disabled in these tests |
| `NETGUARD_KERNEL_EVENTS` | Existing optional kernel event publication | Disabled in these tests |

Numeric settings are parsed using `strtol` and checked against their permitted range. Invalid values use the configured default with a diagnostic. The queue array is allocated for 32 entries after the capacity change; the runtime queue limit controls effective occupancy and circular indexing. Therefore, the later 10-versus-32 comparisons do not compare two differently sized static allocations.

## 4. Initial 100-packet benchmarks

The sender generated 120 local UDP datagrams, and the capture was limited to 100 packets. Normal traffic included a fixed 10 ms delay; burst traffic omitted the delay.

| Metric | Normal, Q10 | Burst, Q10 | Burst, Q32 |
|---|---:|---:|---:|
| Received / processed | 100 / 100 | 100 / 100 | 100 / 100 |
| Elapsed capture/analysis (s) | 1.032603 | 0.009578 | 0.095811 |
| Observed processing rate (pps) | 96.84 | 10440.21 | 1043.72 |
| Queue peak | 10/10 | 10/10 | 32/32 |
| Queue-full waits | 27 | 9 | 3 |
| Mean analysis (µs) | 71.71 | 4.34 | 23.18 |
| Max analysis (µs) | 6161.55 | 21.56 | 112.14 |
| PCAP received | 240 | 240 | 240 |
| PCAP drops | 0 | 0 | 0 |
| Peak resident memory (KiB) | 6040 | 6036 | 6156 |

The short burst measurements are highly sensitive to buffering and scheduling. The larger queue had fewer full-wait events in the initial burst experiment, but the supplied generation durations differed substantially. These results establish instrumentation functionality, not a guaranteed optimization.

## 5. Extended 6000-packet benchmarks

The reusable script `linux_engine/tests/run_performance_benchmarks.sh` runs four alternating queue-limit trials (10, 32, 10, 32), generates 6200 loopback UDP datagrams per trial, limits capture to 6000 packets, records the GNU time output, and samples process CPU and resident memory once per second using pidstat. A bounded timeout prevents an indefinitely waiting benchmark.

### 5.1 Exploratory variable-rate trials (1000 ms capture timeout)

The first extended trial used a relative 1 ms sleep between send operations. The offered rate was not reproducible on the single-vCPU VM.

| Metric | Run 1 Q10 | Run 2 Q32 | Run 3 Q10 | Run 4 Q32 |
|---|---:|---:|---:|---:|
| Generator rate (pps) | 595.53 | 672.86 | 572.16 | 205.08 |
| Processed packets | 6000 | 6000 | 6000 | 6000 |
| Processing rate (pps) | 584.66 | 731.46 | 585.49 | 202.04 |
| Queue-full waits | 3880 | 3405 | 4091 | 917 |
| Mean analysis (µs) | 11.14 | 11.48 | 12.57 | 16.30 |
| Max analysis (µs) | 2810.99 | 3121.25 | 2298.80 | 15188.48 |
| Mean sampled CPU (%) | 1.00 | 1.11 | 1.00 | 0.30 |
| Peak resident memory (KiB) | 6068 | 6088 | 6104 | 6088 |
| PCAP drops | 0 | 0 | 0 | 0 |
| Exit status | 0 | 0 | 0 | 0 |

The variable generator rates, especially the slow fourth trial, prevent a clean causal comparison. The results motivated a fixed-deadline generator.

### 5.2 Fixed-rate trials (1000 ms capture timeout)

The script was improved to schedule transmission against absolute monotonic deadlines at a target rate of 400 packets/s. It reports transmission deadlines missed by more than one packet interval. The generator can catch up after a delay, so the average offered rate is well matched while instantaneous traffic can still be bursty.

| Metric | Run 1 Q10 | Run 2 Q32 | Run 3 Q10 | Run 4 Q32 |
|---|---:|---:|---:|---:|
| Generator rate (pps) | 399.99 | 399.97 | 399.99 | 399.68 |
| Late deadlines (of 6200) | 510 | 379 | 527 | 594 |
| Processed packets | 6000 | 6000 | 6000 | 6000 |
| Processing rate (pps) | 418.36 | 418.29 | 418.32 | 418.16 |
| Queue peak | 10/10 | 32/32 | 10/10 | 32/32 |
| Queue-full waits | 4139 | 3410 | 3795 | 3321 |
| Mean analysis (µs) | 10.96 | 12.04 | 11.73 | 10.47 |
| Max analysis (µs) | 1843.74 | 3331.07 | 5585.87 | 949.81 |
| Mean sampled CPU (%) | 0.67 | 0.67 | 0.60 | 0.67 |
| Peak resident memory (KiB) | 6152 | 6152 | 6096 | 6068 |
| PCAP drops | 0 | 0 | 0 | 0 |
| Exit status | 0 | 0 | 0 | 0 |

Average queue-full waits decreased from 3967 at effective capacity 10 to 3365.5 at effective capacity 32 (15.16% reduction). Average processing rate was approximately 418.34 versus 418.23 packets/s. The capture callback timing window need not exactly match the generator's whole-run interval, explaining rates above the offered average in these buffered runs.

### 5.3 Optimized fixed-rate trials (100 ms capture timeout)

Following the latency experiment in Section 6, the capture timeout default was reduced from 1000 ms to 100 ms and the same four-trial workload was repeated.

| Metric | Run 1 Q10 | Run 2 Q32 | Run 3 Q10 | Run 4 Q32 |
|---|---:|---:|---:|---:|
| Generator rate (pps) | 399.99 | 399.97 | 399.75 | 399.99 |
| Late deadlines (of 6200) | 554 | 910 | 350 | 532 |
| Processed packets | 6000 | 6000 | 6000 | 6000 |
| Processing rate (pps) | 402.13 | 401.49 | 399.21 | 399.96 |
| Queue peak | 10/10 | 32/32 | 10/10 | 32/32 |
| Queue-full waits | 2076 | 135 | 2290 | 127 |
| Mean analysis (µs) | 16.01 | 13.34 | 13.32 | 13.92 |
| Max analysis (µs) | 10281.71 | 5129.90 | 6595.67 | 4763.77 |
| Mean sampled CPU (%) | 0.87 | 0.73 | 0.87 | 0.73 |
| Peak resident memory (KiB) | 6104 | 6144 | 6088 | 6100 |
| PCAP drops | 0 | 0 | 0 | 0 |
| Exit status | 0 | 0 | 0 | 0 |

| Summary (100 ms) | Queue 10 | Queue 32 |
|---|---:|---:|
| Average processing rate (pps) | 400.67 | 400.73 |
| Average queue-full waits | 2183 | 131 |
| Approx. average sampled CPU (%) | 0.87 | 0.73 |
| Total packets processed (two runs) | 12000 | 12000 |
| Reported PCAP drops | 0 | 0 |

The larger effective queue had about 94.0% fewer full-wait events under this paired laboratory workload. Throughput was virtually unchanged. This is supportive evidence for using a larger queue with a shorter capture buffering timeout, not a statistically established improvement in every traffic scenario. The tests were short, there were two runs per setting, and sender deadline misses indicate scheduling variability.

Across the three extended four-run test series, the engine processed 72,000 packets, with zero oversized callback packets and zero reported PCAP drops in each trial. The 72,000 figure is a sum across 12 independent configured runs, not a continuous traffic stream. It excludes the initial 100-packet benchmarks and the separate 3000-packet live telemetry test.

## 6. Local Modbus security alert latency

### 6.1 Measurement method

`linux_engine/tests/measure_alert_latency.py` submits a read of holding register address 4 (one register, Unit ID 1) to the existing local virtual PLC. This is outside NetGuard-RT's authorized register range (0–3).

A Python watcher polls the isolated security log approximately every 2 ms and observes a new complete matching alert line. Monotonic timestamps bracket the application request and observation of the new log record. Ten sequential requests were tested for each timeout setting. The test uses separate generated logs in the build directory, avoiding contamination of normal dashboard security records.

This is **request-to-log observation latency**. It includes client execution, local transport, capture buffering, queueing, security processing, synchronous notification attempts, log writing and polling/scheduling delay. It does not prove that the record is durable on storage, measure physical STM32 notification receipt or isolate pure IDS execution time. The PLC responses did not report protocol errors; these are passive detection trials against protected loopback, not verified prevention trials.

### 6.2 Observed results

| Trial | Timeout 1000 ms (ms) | Timeout 100 ms (ms) |
|---|---:|---:|
| 1 | 378.875 | 100.201 |
| 2 | 519.411 | 10.775 |
| 3 | 515.840 | 21.555 |
| 4 | 536.150 | 15.572 |
| 5 | 509.446 | 32.153 |
| 6 | 525.745 | 15.378 |
| 7 | 516.035 | 16.059 |
| 8 | 506.374 | 13.319 |
| 9 | 516.668 | 17.695 |
| 10 | 524.876 | 36.691 |
| Successful measurements | 10/10 | 10/10 |
| Minimum (ms) | 378.875 | 10.775 |
| Mean (ms) | 504.942 | 27.940 |
| Median (ms) | 516.352 | 16.877 |
| Maximum (ms) | 536.150 | 100.201 |

The mean decreased by approximately 94.47%, from 504.942 to 27.940 ms (about 18.1 times lower). The maximum observed value also decreased, but it is an observed sample maximum, not a guaranteed worst-case bound. The capture buffering timeout is not a hard packet-delivery deadline; behavior depends on the capture platform and workload.

The shorter timeout was subsequently exercised in the extended benchmarks in Section 5.3 with no reported PCAP drops. Both shorter timeout and larger queue were retained as default laboratory configuration values.

## 7. Dashboard integration

### 7.1 Recorded benchmark records

`dashboard/performance_report.py` imports performance summaries and GNU time results from completed benchmark logs into an atomically replaced JSON file in the ignored runtime directory. The Flask route `/api/performance` returns these recorded results. The dashboard table displays the packet count, rate, queue occupancy, waits, drops, analysis duration and memory for each imported run.

The first three benchmark records were displayed successfully in the browser. Additional completed runs can be imported through the same script. These records are explicitly labeled as recorded benchmarks, not continuous live measurements.

### 7.2 Live metrics

The optional live publisher in `linux_engine/src/live_metrics.c` uses a separate pthread to collect synchronized copies of engine counters at approximately one-second intervals. The queue mutex protects the counter snapshot and is not held during file writing. Each sample contains:

- monotonic reception/sample timestamp and Linux boot ID;
- process ID and capture session state;
- received/processed counts and interval processing rate;
- current and peak queue depth, effective capacity and full-wait count;
- cumulative average and maximum analysis time;
- CPU use estimated from consecutive process CPU-time measurements;
- resident memory estimated from `/proc/self/statm`.

The publisher writes a temporary file and atomically replaces the configured JSON snapshot. A normal cleanup stops and joins the publisher, publishing a final stopped snapshot. The snapshot includes no raw packet contents or source addresses. The runtime path must be explicitly enabled and must be writable by the engine.

The Flask reader `dashboard/engine_metrics.py` rejects snapshots from a different Linux boot and uses monotonic sample age to classify telemetry. The endpoint `/api/linux-performance` and `linux_engine` field in `/api/dashboard` expose the report. The UI polls the live metrics API and updates the engine health row and dedicated telemetry panel.

| Status | Interpretation |
|---|---|
| live | Fresh metrics snapshot (age no more than five seconds) |
| stopped | Final snapshot published during normal cleanup |
| stale | Prior active-session snapshot has not been refreshed within five seconds |
| unavailable | Missing, unreadable or invalid snapshot, or boot ID mismatch |

A fresh report with zero processing rate may represent an idle capture session. Fresh telemetry shows that the metrics publisher is running, not that all security-engine threads are guaranteed to make progress. An abruptly killed process may leave a last known capturing state; the stale label distinguishes it from a current state. Cumulative fields in stale/stopped snapshots are historical; live rate and CPU are not displayed as current after a session stops.

### 7.3 Observed telemetry validation

The 3000-packet local telemetry test completed with the following final API snapshot:

| Field | Observed value |
|---|---|
| Status / session state | stopped / stopped |
| Received / processed | 3000 / 3000 |
| Effective queue capacity | 32 |
| Final queue depth | 0 |
| Queue peak | 20 |
| Queue-full waits | 0 |
| Mean / max analysis | 77.45 µs / 11796.69 µs |
| Resident memory in final sample | 4260 KiB |
| Current CPU / processing rate | null / null (stopped) |

A separate idle capture run was interrupted. After waiting for the freshness timeout, its API snapshot reported:

| Field | Observed value |
|---|---|
| Status | stale |
| Sample age | 11.1 s |
| Last known session state | capturing |
| Received / processed | 0 / 0 |
| Last sampled rate | 0.0 pps |
| Last sampled CPU | 0.51% |
| Last sampled resident memory | 6108 KiB |

This demonstrates final-state and stale-state handling on the VM. The publisher was separately smoke-tested with live and stopped samples. A fresh VM live API snapshot should be retained with the final evidence when available; the above stale report is not proof of a current live session.

## 8. Reproduction

### 8.1 Build and extended benchmarks

```bash
cd ~/NetGuard-RT/linux_engine
make
bash tests/run_performance_benchmarks.sh
```

The script prints its generated output directory under `/tmp`. To compare timeout settings, use the matching build defaults or explicitly set the capture timeout for the test environment. The committed defaults for the tested final implementation are 100 ms and 32 queue entries.

### 8.2 Local latency test

Start the existing virtual Modbus server in its virtual environment:

```bash
cd ~/NetGuard-RT/tests/modbus
source ~/modbus_env/bin/activate
python modbus_server.py
```

In another terminal, create an isolated output directory and start the engine:

```bash
cd ~/NetGuard-RT/linux_engine
engine="$PWD/build/netguard"
test_dir=$(mktemp -d "$PWD/build/latency.XXXXXX")
printf '%s\n' "$test_dir" > build/latency_dir.txt
cd "$test_dir"
sudo env NETGUARD_HEARTBEAT=0 NETGUARD_KERNEL_EVENTS=0 \
    NETGUARD_CAPTURE_COUNT=1000000 NETGUARD_CAPTURE_TIMEOUT_MS=100 \
    stdbuf -oL -eL "$engine" "tcp port 1502"
```

Execute the latency test from another terminal:

```bash
cd ~/NetGuard-RT/linux_engine
source ~/modbus_env/bin/activate
python tests/measure_alert_latency.py
```

Stop the engine and server after the test. To compare configurations, repeat using a new isolated directory and a 1000 ms timeout.

### 8.3 Recorded benchmark import

From the dashboard directory, pass one or more labeled completed logs:

```bash
python3 performance_report.py \
    --run "Fixed workload / Queue 32 / 100 ms" /path/to/completed.log
```

The import replaces the previous recorded run collection. To retain several runs, include all desired `--run LABEL PATH` arguments in the same invocation. The generated runtime JSON file is not committed.

### 8.4 Live telemetry

Start the dashboard in its existing environment:

```bash
cd ~/NetGuard-RT/dashboard
source ~/netguard_dashboard_env/bin/activate
mkdir -p runtime
python app.py
```

Start an engine session with publication enabled:

```bash
cd ~/NetGuard-RT/linux_engine
sudo env NETGUARD_HEARTBEAT=0 NETGUARD_KERNEL_EVENTS=0 \
    NETGUARD_CAPTURE_COUNT=3000 \
    NETGUARD_LIVE_METRICS="$PWD/../dashboard/runtime/linux_performance.json" \
    stdbuf -oL -eL ./build/netguard "udp and dst port 19019"
```

Send benign UDP traffic to the local bound receiver as in the benchmark script. View the dashboard at `http://127.0.0.1:5000` and inspect the API:

```bash
curl -fsS http://127.0.0.1:5000/api/linux-performance | python3 -m json.tool
```

Normal finite capture ends with a stopped snapshot. Abrupt termination may leave the last active snapshot, which should age to stale. Do not interpret stale values as a health indication.

## 9. Implementation changes

| Path | Purpose |
|---|---|
| `linux_engine/include/config.h` | Queue capacity and capture timeout defaults |
| `linux_engine/src/capture.c` | Counters, timing, runtime configuration, snapshot synchronization |
| `linux_engine/include/live_metrics.h` | Snapshot structure and publisher interface |
| `linux_engine/src/live_metrics.c` | Periodic publisher, process resource sampling, atomic file replacement |
| `linux_engine/tests/run_performance_benchmarks.sh` | Repeatable local load test and resource samples |
| `linux_engine/tests/measure_alert_latency.py` | Local Modbus request-to-log latency experiment |
| `dashboard/performance_report.py` | Recorded benchmark import and read |
| `dashboard/engine_metrics.py` | Freshness-aware live snapshot reader |
| `dashboard/app.py` | Recorded and live performance APIs |
| `dashboard/templates/index.html` | Performance tables, live telemetry panel and health row |
| `dashboard/static/performance.js` | Display of recorded benchmarks |
| `dashboard/static/linux_performance.js` | Polling and display of live engine telemetry |

## 10. Limitations and next steps

- One virtual CPU, local loopback, synthetic UDP and a simulated PLC are not representative of a physical industrial network or sustained production traffic.
- Absolute sender deadlines improved rate matching but deadline misses remained. More independent trials and longer tests are needed for stable statistical conclusions.
- The observed queue-full wait count does not measure total blocking duration or individual packet queue delay.
- Periodic live publisher overhead was not independently benchmarked against the same workload with publication disabled.
- Capture timeout 100 ms is an optimized laboratory default, not a worst-case latency contract.
- The UART and kernel-event paths were disabled or hardware was absent during these tests; physical end-to-end event delivery, long-run recovery and throughput under concurrent hardware operation remain unmeasured in this module.
- No hard real-time, safety certification or guaranteed intrusion prevention claim is made.
- The dashboard remains read-only and local. Runtime JSON, raw logs and generated build artifacts are excluded from version control. Process termination with Ctrl+C does not guarantee full graceful cleanup; stale-state handling is intentional.
- Module 20 can address configuration validation, controlled shutdown behavior, resource limits and further system hardening.

## 11. Status

The benchmark instrumentation, repeated local workload tests, capture timeout and queue optimization experiments, recorded performance display, local security alert latency test and optional live telemetry implementation are complete for the tested scope. Normal finite-stop and stale-state telemetry were observed on the VM. Technical documentation records the actual results, reproduction procedures and limitations.
