import os
import json
import time
from pathlib import Path

STATE_DIR = os.environ.get("NETGUARD_STATE_DIR")

SNAPSHOT = (
    Path(STATE_DIR) / "linux_performance.json"
    if STATE_DIR
    else Path(__file__).resolve().parent / "runtime/linux_performance.json"
)
BOOT_ID = Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def read_linux_metrics():
    try:
        report = json.loads(SNAPSHOT.read_text())
        if report["boot_id"] != BOOT_ID:
            return {"status": "unavailable"}

        age = (time.monotonic_ns() - report["sample_ns"]) / 1e9
        state = report["state"]

        if age < 0 or state not in ("capturing", "draining", "stopped"):
            return {"status": "unavailable"}

        if state == "stopped":
            status = "stopped"
        else:
            status = "live" if age <= 5 else "stale"

        return {"status": status, "age_seconds": round(age, 1),
                "report": report}
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return {"status": "unavailable"}
