import argparse
import json
import os
import re
from pathlib import Path
from datetime import datetime, timezone

RUNTIME = Path(__file__).resolve().parent / "runtime"
FILE = RUNTIME / "performance.json"


def parse_benchmark(label, filename):
    text = Path(filename).read_text()

    def field(name, converter=float):
        match = re.search(
            rf"^\s*{re.escape(name)}\s*:\s*(\d+(?:\.\d+)?)",
            text,
            re.MULTILINE
        )
        return converter(match.group(1)) if match else None

    queue = re.search(
        r"Queue peak\s*:\s*(\d+)/(\d+)", text
    )

    if not queue or field("Packets processed", int) is None:
        raise ValueError(f"Incomplete benchmark: {filename}")

    return {
        "name": label,
        "received": field("Packets received", int),
        "processed": field("Packets processed", int),
        "throughput": field("Throughput"),
        "queue_peak": int(queue.group(1)),
        "queue_capacity": int(queue.group(2)),
        "queue_full_waits": field("Queue full waits", int),
        "pcap_drops": field("PCAP drops", int),
        "average_analysis_us": field("Average analysis"),
        "maximum_analysis_us": field("Maximum analysis"),
        "peak_memory_kib": field(
            "Maximum resident set size (kbytes)", int
        ),
        "user_cpu_seconds": field("User time (seconds)"),
        "system_cpu_seconds": field("System time (seconds)"),
        "exit_status": field("Exit status", int)
    }


def read_performance():
    try:
        return json.loads(FILE.read_text())
    except (OSError, ValueError):
        return {"status": "unavailable", "runs": []}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--run", nargs=2, action="append", required=True
    )

    args = parser.parse_args()

    data = {
        "status": "recorded",
        "imported_at": datetime.now(timezone.utc).isoformat(),
        "runs": [
            parse_benchmark(label, path)
            for label, path in args.run
        ]
    }

    RUNTIME.mkdir(exist_ok=True)

    temporary = FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=4))
    os.replace(temporary, FILE)

    print("Saved benchmark records:", len(data["runs"]))
