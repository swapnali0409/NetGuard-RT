import time
import statistics
from pathlib import Path
from threading import Thread
from queue import Queue
from pymodbus.client import ModbusTcpClient

root = Path(__file__).resolve().parent.parent

test_dir = Path(
    (root / "build/latency_dir.txt").read_text().strip()
)

log_file = test_dir / "security_alerts.log"

target = "[ALERT] Modbus Policy Violation | Source: 127.0.0.1"


def alert_count():
    try:
        return sum(
            target in line and line.endswith("\n")
            for line in log_file.read_text().splitlines(
                keepends=True
            )
        )
    except FileNotFoundError:
        return 0


def wait_for_alert(previous, messages):
    deadline = time.monotonic() + 5

    while time.monotonic() < deadline:
        if alert_count() > previous:
            messages.put(time.monotonic_ns())
            return

        time.sleep(0.002)

    messages.put(None)


client = ModbusTcpClient("127.0.0.1", port=1502)

measurements = []

try:
    if not client.connect():
        raise RuntimeError("Virtual PLC unavailable")

    for i in range(10):
        previous = alert_count()
        messages = Queue()

        watcher = Thread(
            target=wait_for_alert,
            args=(previous, messages),
            daemon=True
        )
        watcher.start()

        start = time.monotonic_ns()

        response = client.read_holding_registers(
            address=4,
            count=1,
            slave=1
        )

        observed = messages.get(timeout=6)
        watcher.join()

        if observed is None:
            print(f"Test {i + 1}: Alert timeout")
        elif observed < start:
            print(f"Test {i + 1}: Unexpected prior alert")
        else:
            latency = (observed - start) / 1e6
            measurements.append(latency)

            print(
                f"Test {i + 1}: {latency:.3f} ms"
                f" | PLC response error: {response.isError()}"
            )

        time.sleep(0.5)

finally:
    client.close()

print("\n===== SECURITY ALERT LATENCY =====")
print("Successful measurements:", len(measurements), "/ 10")

if measurements:
    print(f"Minimum: {min(measurements):.3f} ms")
    print(f"Average: {statistics.mean(measurements):.3f} ms")
    print(f"Median : {statistics.median(measurements):.3f} ms")
    print(f"Maximum: {max(measurements):.3f} ms")

if len(measurements) != 10:
    raise SystemExit(1)
