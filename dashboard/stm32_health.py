import json
import os
import select
import termios
import tty
import time
from pathlib import Path

DEVICE = "/dev/ttyACM0"

RUNTIME = Path(__file__).resolve().parent / "runtime"
HEALTH_FILE = RUNTIME / "stm32_health.json"

BOOT_ID = Path(
    "/proc/sys/kernel/random/boot_id"
).read_text().strip()

FIELDS = {
    "Uptime",
    "UART Task",
    "Security Task",
    "LED Task",
    "Linux Link",
    "System Tasks",
    "Dropped Bytes",
    "UART Errors",
    "Rearm Errors",
    "Dropped Events",
    "LED Drops",
    "Watchdog Reset",
    "IWDG Refresh"
}


def save_health(report):
    RUNTIME.mkdir(exist_ok=True)

    snapshot = {
        "boot_id": BOOT_ID,
        "received_at": time.monotonic(),
        "report": report
    }

    temporary = HEALTH_FILE.with_suffix(".tmp")

    temporary.write_text(json.dumps(snapshot))

    os.replace(temporary, HEALTH_FILE)


def read_health():
    try:
        data = json.loads(HEALTH_FILE.read_text())

        if data["boot_id"] != BOOT_ID:
            return {"status": "unavailable"}

        age = time.monotonic() - data["received_at"]

        return {
            "status": "live" if 0 <= age <= 5 else "stale",
            "age_seconds": round(age, 1),
            "report": data["report"]
        }

    except (OSError, ValueError, KeyError, TypeError):
        return {"status": "unavailable"}


def collect_once():
    fd = os.open(
        DEVICE,
        os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK
    )

    try:
        tty.setraw(fd, termios.TCSANOW)

        settings = termios.tcgetattr(fd)

        settings[4] = termios.B115200
        settings[5] = termios.B115200

        settings[2] |= termios.CLOCAL | termios.CREAD
        settings[2] &= ~termios.CRTSCTS

        termios.tcsetattr(
            fd, termios.TCSANOW, settings
        )

        print("STM32 telemetry collector started",
              flush=True)

        buffer = b""
        report = None
        last_report = time.monotonic()
        trace_enabled = os.getenv("NETGUARD_STM32_EVENT_TRACE") == "1"
        event_trace = False

        while True:
            if time.monotonic() - last_report > 10:
                raise OSError("Health report timeout")

            ready, _, _ = select.select(
                [fd], [], [], 1
            )

            if not ready:
                continue

            try:
                chunk = os.read(fd, 4096)
            except BlockingIOError:
                continue

            if not chunk:
                raise OSError("Serial connection closed")

            buffer += chunk

            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)

                line = line.decode(
                    "utf-8", errors="replace"
                ).strip()

                if trace_enabled:
                    if line.startswith("====="):
                        event_trace = (
                            line == "===== SECURITY EVENT ====="
                        )

                    if event_trace and line:
                        print("[STM32 EVENT]", line, flush=True)

                if line == "===== SYSTEM HEALTH =====":
                    report = {}
                    continue

                if line.startswith("====="):
                    report = None
                    continue

                if report is None or ":" not in line:
                    continue

                key, value = line.split(":", 1)
                key = key.strip()

                if key in FIELDS:
                    report[key] = value.strip()

                if FIELDS.issubset(report):
                    save_health(report)
                    last_report = time.monotonic()

                    print(
                        "[STM32]",
                        report["System Tasks"],
                        "| Uptime:",
                        report["Uptime"],
                        flush=True
                    )

                    report = None

            if len(buffer) > 4096:
                buffer = b""
                report = None

    finally:
        os.close(fd)



def collect():
    while True:
        try:
            collect_once()
        except (OSError, termios.error) as error:
            print(
                "[STM32] Connection lost:",
                error,
                "| Retrying in 2 seconds",
                flush=True
            )
            time.sleep(2)


if __name__ == "__main__":
    try:
        collect()
    except KeyboardInterrupt:
        print("\nTelemetry collector stopped")
    except OSError as error:
        print("Serial error:", error)
