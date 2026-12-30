import gzip
import zlib
from contextlib import closing
import re
from collections import Counter, deque
from datetime import datetime
from ipaddress import ip_address

LOG_PATTERN = re.compile(
    r"^\[(?P<timestamp>.*?)\] "
    r"\[(?P<category>ALERT|IPS)\] "
    r"(?P<message>.*?) \| "
    r"(?P<field>Source|IP): (?P<ip>\S+)$"
)


def iter_log_lines(path):
    # Read older retained archives before the active file.
    for index in range(7, 0, -1):
        plain = path.with_name(f"{path.name}.{index}")
        compressed = path.with_name(f"{path.name}.{index}.gz")

        try:
            if plain.is_file():
                with plain.open(
                    "r", encoding="utf-8", errors="replace"
                ) as archive:
                    yield from archive

            elif compressed.is_file():
                with gzip.open(
                    compressed, "rt",
                    encoding="utf-8", errors="replace"
                ) as archive:
                    yield from archive

        except FileNotFoundError:
            # An archive may have been rotated during reading.
            continue

    with path.open(
        "r", encoding="utf-8", errors="replace"
    ) as active:
        yield from active


def read_log(path, category):
    recent = deque(maxlen=50)

    event_counts = Counter()
    source_counts = Counter()
    daily_counts = Counter()

    total = 0
    skipped = 0

    try:
        with closing(iter_log_lines(path)) as file:

            for line in file:
                if not line.endswith("\n"):
                    continue

                match = LOG_PATTERN.fullmatch(line.strip())

                if not match:
                    skipped += 1
                    continue

                data = match.groupdict()

                if data["category"] != category:
                    skipped += 1
                    continue

                try:
                    timestamp = datetime.strptime(
                        data["timestamp"],
                        "%Y-%m-%d %H:%M:%S"
                    )

                    ip_address(data["ip"])

                except ValueError:
                    skipped += 1
                    continue

                event = {
                    "timestamp": data["timestamp"],
                    "category": data["category"],
                    "message": data["message"],
                    "source_ip": data["ip"]
                }

                recent.append(event)

                event_counts[data["message"]] += 1
                source_counts[data["ip"]] += 1
                daily_counts[timestamp.date().isoformat()] += 1

                total += 1

    except (OSError, EOFError, zlib.error):
        return {
            "status": "unavailable",
            "total": None,
            "recent": []
        }

    return {
        "status": "available",
        "total": total,
        "skipped_lines": skipped,
        "by_type": dict(event_counts),
        "by_source": dict(source_counts.most_common(10)),
        "by_date": dict(sorted(daily_counts.items())),
        "recent": list(reversed(recent))
    }
