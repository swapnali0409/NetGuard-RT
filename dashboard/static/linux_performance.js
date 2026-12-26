async function loadLinuxPerformance() {
    const status = document.getElementById("linuxPerformanceStatus");
    const health = document.getElementById("linuxEngineHealth");
    const details = document.getElementById("linuxPerformanceRows");
    try {
        const response = await fetch("/api/linux-performance",
                                     { cache: "no-store" });
        if (!response.ok) throw new Error("API error");
        const data = await response.json();
        const labels = {
            live: "Telemetry live",
            stopped: "Last session stopped",
            stale: "Telemetry stale",
            unavailable: "Telemetry unavailable"
        };
        const label = labels[data.status] || "Telemetry unavailable";
        health.textContent = label;
        health.className = data.status === "live" ? "good" : "neutral";
        status.textContent = data.report
            ? label + " | Sample age: " + data.age_seconds + " s"
            : label;
        details.replaceChildren();
        if (!data.report) return;

        const r = data.report;
        const visible = v => v == null ? "Not available" : v;
        const live = v => data.status === "live" ? visible(v) : "Not live";
        const rows = [
            ["Session state", r.state],
            ["Process ID", r.pid],
            ["Packets received", r.received],
            ["Packets processed", r.processed],
            ["Processing rate (packets/sec)", live(r.processed_per_second)],
            ["Current queue", r.queue_depth + "/" + r.queue_capacity],
            ["Peak queue", r.queue_peak + "/" + r.queue_capacity],
            ["Queue-full waits", r.queue_full_waits],
            ["Average analysis (us)", r.average_analysis_us],
            ["Maximum analysis (us)", r.maximum_analysis_us],
            ["Process CPU (%)", live(r.cpu_percent)],
            ["Resident RAM (MiB)", r.rss_kib >= 0
                ? (r.rss_kib / 1024).toFixed(2) : "Unavailable"]
        ];
        for (const [key, value] of rows) {
            const item = document.createElement("div");
            const name = document.createElement("span");
            const number = document.createElement("b");
            name.textContent = key;
            number.textContent = visible(value);
            item.append(name, number);
            details.appendChild(item);
        }
    } catch (error) {
        health.textContent = "Telemetry unavailable";
        health.className = "neutral";
        status.textContent = "Telemetry unavailable";
        details.replaceChildren();
    }
}

async function refreshLinuxPerformance() {
    await loadLinuxPerformance();
    setTimeout(refreshLinuxPerformance, 2000);
}
refreshLinuxPerformance();
