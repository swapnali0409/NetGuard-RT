import os
from performance_report import read_performance
from log_reader import read_log
from stm32_health import read_health
from flask import Flask, jsonify, render_template
from engine_metrics import read_linux_metrics
from pathlib import Path

app = Flask(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent

STATE_DIR = Path(os.environ.get(
    "NETGUARD_STATE_DIR",
    PROJECT_ROOT / "linux_engine"
))

SECURITY_LOG = STATE_DIR / "security_alerts.log"
PREVENTION_LOG = STATE_DIR / "prevention_events.log"


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/health")
def health():
    return jsonify({
        "service": "NetGuard-RT Dashboard",
        "api_status": "online",
        "security_log_available": SECURITY_LOG.is_file(),
        "prevention_log_available": PREVENTION_LOG.is_file()
    })


@app.get("/api/dashboard")
def dashboard_data():
    return jsonify({
        "security": read_log(SECURITY_LOG, "ALERT"),
        "prevention": read_log(PREVENTION_LOG, "IPS"),
        "stm32": read_health(),
        "linux_engine": read_linux_metrics()
    })

@app.get("/api/performance")
def performance():
    return jsonify(read_performance())


@app.get("/api/linux-performance")
def linux_performance():
    return jsonify(read_linux_metrics())


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
