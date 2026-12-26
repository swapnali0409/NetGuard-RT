async function loadPerformance() {
    const status = document.getElementById("performanceStatus");
    const body = document.getElementById("performanceRows");

    try {
        const response = await fetch("/api/performance");

        if (!response.ok)
            throw new Error("API unavailable");

        const data = await response.json();
        body.replaceChildren();

        if (data.status !== "recorded") {
            status.textContent = "No benchmark records available";
            return;
        }

        status.textContent =
            `${data.runs.length} recorded benchmark runs`;

        for (const run of data.runs) {
            const row = document.createElement("tr");

            const values = [
                run.name,
                run.processed,
                run.throughput,
                `${run.queue_peak}/${run.queue_capacity}`,
                run.queue_full_waits,
                run.pcap_drops,
                run.average_analysis_us,
                run.maximum_analysis_us,
                run.peak_memory_kib == null
                    ? null
                    : (run.peak_memory_kib / 1024).toFixed(2)
            ];

            for (const value of values) {
                const cell = document.createElement("td");
                cell.textContent = value ?? "Unavailable";
                row.appendChild(cell);
            }

            body.appendChild(row);
        }
    } catch (error) {
        status.textContent = "Performance data unavailable";
    }
}

loadPerformance();
