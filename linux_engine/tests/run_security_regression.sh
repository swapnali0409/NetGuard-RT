#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "$0")/.."

make

OUT="$PWD/build/security_regression"
mkdir -p "$OUT"

FLAGS=(
    -Wall -Wextra -O2 -g
    -D_FORTIFY_SOURCE=2
    -fstack-protector-strong
    -fPIE -pie
    -Wl,-z,relro,-z,now,-z,noexecstack
    -Iinclude -pthread
)

MODBUS=(
    src/modbus.c
    src/modbus_security.c
    src/modbus_rate.c
    src/modbus_frame.c
)

INTEGRATION=(
    src/ids.c
    src/ips.c
    src/firewall.c
    src/logger.c
    src/kernel_event.c
    src/modbus_inspection.c
)

passed=0

run_test()
{
    local name="$1"
    local work

    work=$(mktemp -d "$OUT/run.XXXXXX")

    echo
    echo "===== $name ====="

    if (
        cd "$work"
        NETGUARD_KERNEL_EVENTS=0 \
        NETGUARD_HEARTBEAT=0 \
        "$OUT/$name"
    ) > "$OUT/$name.log" 2>&1
    then
        grep -E 'Passed:|Failed:|ALL.*PASSED' \
            "$OUT/$name.log" || true

        echo "[PASS] $name"
        passed=$((passed + 1))
    else
        cat "$OUT/$name.log"
        echo "[FAIL] $name"
        exit 1
    fi
}

for name in \
    modbus_validation_test \
    modbus_advanced_policy_test \
    modbus_device_test \
    modbus_rate_test \
    modbus_frame_test
do
    gcc "${FLAGS[@]}" \
        "tests/$name.c" \
        "${MODBUS[@]}" \
        -o "$OUT/$name"

    run_test "$name"
done

for name in \
    modular_smoke_test \
    modbus_advanced_integration_test
do
    EXTRA=()

    if [[ "$name" == "modbus_advanced_integration_test" ]]; then
        EXTRA=(-Wl,--wrap=clock_gettime)
    fi

    gcc "${FLAGS[@]}" \
        "tests/$name.c" \
        "${MODBUS[@]}" \
        "${INTEGRATION[@]}" \
        "${EXTRA[@]}" \
        -o "$OUT/$name"

    run_test "$name"
done

gcc -Wall -Wextra -Werror -O1 -g \
    -fsanitize=address,undefined \
    -fno-omit-frame-pointer \
    -fno-pie -no-pie \
    -Iinclude \
    tests/parser_bounds_test.c \
    src/parser.c \
    -o "$OUT/parser_bounds_test"

run_test parser_bounds_test

echo
echo "===== SECURITY REGRESSION SUMMARY ====="
echo "Test suites passed: $passed"
echo "Failed suites: 0"
echo "Complete logs: $OUT"
