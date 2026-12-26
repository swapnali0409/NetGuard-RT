#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")/.."

if pgrep -x netguard >/dev/null; then
    echo "Stop the existing NetGuard engine first."
    exit 1
fi

make
sudo -v

RESULT_DIR=$(mktemp -d /tmp/netguard-module19.XXXXXX)

echo "Benchmark results: $RESULT_DIR"

run=0

for queue in 10 32 10 32; do

    run=$((run + 1))

    log="$RESULT_DIR/run_${run}_queue_${queue}.log"
    samples="$RESULT_DIR/run_${run}_resources.log"

    echo
    echo "===== Run $run | Queue $queue ====="

    sudo -n timeout -k 5s 60s env \
        LC_ALL=C \
        NETGUARD_HEARTBEAT=0 \
        NETGUARD_KERNEL_EVENTS=0 \
        NETGUARD_CAPTURE_COUNT=6000 \
        NETGUARD_QUEUE_LIMIT="$queue" \
        /usr/bin/time -v stdbuf -oL -eL \
        ./build/netguard \
        "udp and dst host 127.0.0.1 and dst port 19019" \
        > "$log" 2>&1 &

    engine_job=$!

    for attempt in $(seq 1 100); do
        if grep -q "Capture thread started" "$log"; then
            break
        fi
        sleep 0.1
    done

    if ! grep -q "Capture thread started" "$log"; then
        echo "Capture startup failed. Check $log"
        wait "$engine_job" || true
        exit 1
    fi

    pid=$(pgrep -nx netguard)

    LC_ALL=C pidstat -h -u -r -p "$pid" 1 \
        > "$samples" &

    monitor=$!

    python3 - <<'PY'
import socket
import time

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rx, \
     socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:

    rx.bind(("127.0.0.1", 19019))
    rx.settimeout(2)

    start = time.monotonic()

    target_rate = 400
    period = 1.0 / target_rate
    late_packets = 0

    for i in range(6200):
        deadline = start + (i + 1) * period

        remaining = deadline - time.monotonic()

        if remaining > 0:
            time.sleep(remaining)

        if time.monotonic() - deadline > period:
            late_packets += 1

        tx.sendto(b"NetGuard sustained test",
                  ("127.0.0.1", 19019))
        rx.recvfrom(1024)

    print("Target generation rate:", target_rate, "pps")
    print("Late transmission deadlines:", late_packets)

    elapsed = time.monotonic() - start

    print(f"Generated packets: 6200")
    print(f"Generation duration: {elapsed:.3f} s")
    print(f"Generation rate: {6200 / elapsed:.2f} pps")
PY

    result=0
    wait "$engine_job" || result=$?

    kill "$monitor" 2>/dev/null || true
    wait "$monitor" 2>/dev/null || true

    if [ "$result" -ne 0 ]; then
        echo "Benchmark failed: exit $result"
        exit "$result"
    fi

    grep -A 12 '===== PERFORMANCE SUMMARY =====' "$log"

    grep -E 'User time|System time|Maximum resident set size|Exit status' "$log"

done

echo
echo "===== RESOURCE SAMPLES ====="

for file in "$RESULT_DIR"/*_resources.log; do
    echo "$file"
    cat "$file"
done

echo
echo "All benchmark runs completed."
echo "Results saved in: $RESULT_DIR"
