"use strict";

const $ = id => document.getElementById(id);
const num = value => Number.isFinite(value) ? value.toLocaleString() : "—";
let snapshot = null;
let activeLog = "security";
let paused = false;
let busy = false;
let timer = null;

function make(tag, className, value) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (value !== undefined) element.textContent = String(value);
    return element;
}

function setHealth(id, label, style) {
    const node = $(id);
    node.textContent = label;
    node.className = style;
}

function empty(node, message) {
    node.replaceChildren(make("p", "empty", message));
}

function validCounts(value) {
    return Object.entries(value || {}).filter(
        ([, count]) => Number.isInteger(count) && count >= 0
    );
}

function renderDaily(log) {
    const node = $("dailyChart");
    const days = validCounts(log.by_date).sort(([a], [b]) => a.localeCompare(b)).slice(-14);
    if (!days.length) {
        empty(node, log.status === "available" ? "No recorded alerts." : "Security log unavailable.");
        return;
    }
    const max = Math.max(1, ...days.map(([, count]) => count));
    node.replaceChildren();
    for (const [date, count] of days) {
        const item = make("div", "day");
        const value = make("span", "day-number", num(count));
        const area = make("div", "bar-area");
        const fill = make("div", "bar-fill");
        fill.style.height = (count / max * 100) + "%";
        area.append(fill);
        const label = make("span", "day-label", date.slice(5));
        item.title = date + ": " + count + " alerts";
        item.setAttribute("aria-label", date + ": " + count + " alerts");
        item.append(value, area, label);
        node.append(item);
    }
}

function renderCategories(log) {
    const node = $("categoryChart");
    const entries = validCounts(log.by_type).sort((a, b) => b[1] - a[1]);
    if (!entries.length) {
        empty(node, log.status === "available" ? "No recorded categories." : "Security log unavailable.");
        return;
    }
    const max = Math.max(1, ...entries.map(([, count]) => count));
    node.replaceChildren();
    for (const [name, count] of entries) {
        const row = make("div", "category-row");
        const track = make("div", "track");
        const bar = make("span");
        bar.style.width = (count / max * 100) + "%";
        track.append(bar);
        row.append(make("span", "category-name", name), track, make("span", "count", num(count)));
        node.append(row);
    }
}

function renderIPS(log) {
    const node = $("ipsBreakdown");
    const entries = validCounts(log.by_type).sort((a, b) => b[1] - a[1]);
    if (!entries.length) {
        empty(node, log.status === "available" ? "No recorded IPS actions." : "Prevention log unavailable.");
        return;
    }
    node.replaceChildren();
    for (const [name, count] of entries) {
        const row = make("div");
        row.append(make("span", "", name), make("b", "", num(count)));
        node.append(row);
    }
}

function renderTable() {
    if (!snapshot) return;
    const log = snapshot[activeLog];
    const list = Array.isArray(log.recent) ? log.recent : [];
    const query = $("searchInput").value.trim().toLowerCase();
    const visible = list.filter(event => [event.timestamp, event.message, event.source_ip, event.category]
        .some(value => String(value || "").toLowerCase().includes(query)));
    const rows = $("eventRows");
    rows.replaceChildren();
    if (!visible.length) {
        const cell = make("td", "", log.status !== "available" ? "Log unavailable." :
            (query ? "No matching records." : "No recorded events."));
        cell.colSpan = 4;
        const row = make("tr");
        row.append(cell);
        rows.append(row);
    } else {
        for (const event of visible) {
            const row = make("tr");
            row.append(make("td", "", event.timestamp), make("td", "", event.message),
                make("td", "", event.source_ip));
            const category = make("td");
            category.append(make("span", "event-kind" + (activeLog === "security" ? " alert" : ""),
                activeLog === "security" ? "Alert" : "IPS action"));
            row.append(category);
            rows.append(row);
        }
    }
    $("tableInfo").textContent = log.status === "available"
      ? visible.length + " shown · " + list.length + " recent loaded · " + num(log.total) + " total parsed records"
      : "Source unavailable.";
}


function renderSTM32(data) {
    const panel = $("stm32Telemetry");
    panel.replaceChildren();

    if (!data || !data.report) {
        setHealth("stm32Health", "Unavailable", "neutral");
        $("telemetryAge").textContent = "No hardware data";
        return;
    }

    const live = data.status === "live";

    setHealth(
        "stm32Health",
        live ? "Telemetry live" : "Telemetry stale",
        live ? "good" : "bad"
    );

    $("telemetryAge").textContent =
        (live ? "Live report" : "Last known report (stale)") +
        " | Received " + data.age_seconds +
        " seconds ago";

    for (const [key, value] of Object.entries(data.report)) {
        const row = make("div");

        row.append(
            make("span", "", key),
            make("b", "", value)
        );

        panel.append(row);
    }
}

function render(data) {
    renderSTM32(data.stm32);
    snapshot = data;
    const security = data.security;
    const ips = data.prevention;
    $("alertTotal").textContent = num(security.total);
    $("ipsTotal").textContent = num(ips.total);
    $("simulatedTotal").textContent = ips.status === "available" ? num(ips.by_type?.["SIMULATED BLOCK"] ?? 0) : "—";
    $("labTotal").textContent = ips.status === "available" ? num(ips.by_type?.["LAB FIREWALL BLOCK"] ?? 0) : "—";
    for (const [log, id] of [[security,"securityHealth"],[ips,"preventionHealth"]]) {
        setHealth(id, log.status === "available" ? "Available" : "Unavailable", log.status === "available" ? "good" : "bad");
    }
    renderDaily(security);
    renderCategories(security);
    renderIPS(ips);
    renderTable();
    const skipped = (security.skipped_lines ?? 0) + (ips.skipped_lines ?? 0);
    const notice = $("dataNotice");
    const available = security.status === "available" && ips.status === "available";
    notice.textContent = (available ? "Historical and current log records. " : "One or more log sources unavailable. ") +
        "Test records are included; simulated blocks are not actual prevented attacks." +
        (skipped ? " Skipped malformed lines: " + skipped + "." : "");
    notice.classList.toggle("error", !available);
}

function schedule() {
    clearTimeout(timer);
    if (!paused && !busy) timer = setTimeout(refresh, 3000);
}

async function refresh() {
    if (busy) return;
    clearTimeout(timer);
    busy = true;
    $("refreshButton").disabled = true;
    const controller = new AbortController();
    const deadline = setTimeout(() => controller.abort(), 5000);
    try {
        const response = await fetch("/api/dashboard", {cache:"no-store", signal:controller.signal});
        if (!response.ok) throw new Error("HTTP " + response.status);
        const data = await response.json();
        if (!data.security || !data.prevention) throw new Error("Unexpected response");
        render(data);
        setHealth("apiHealth", "Reachable", "good");
        $("connectionStatus").textContent = paused ? "Updates paused" : "API reachable";
        $("connectionDot").className = paused ? "status-dot" : "status-dot ok";
        $("lastRefresh").textContent = "Updated " + new Date().toLocaleTimeString();
    } catch (error) {
        $("connectionStatus").textContent = "API unavailable";
        $("connectionDot").className = "status-dot error";
        setHealth("apiHealth", "Unavailable", "bad");
        renderSTM32(null);
        setHealth("securityHealth", "Unknown", "neutral");
        setHealth("preventionHealth", "Unknown", "neutral");
        $("dataNotice").textContent = snapshot
            ? "API unavailable. Showing the last successfully loaded snapshot, which may be stale."
            : "Unable to retrieve event data. Check the Flask backend.";
        $("dataNotice").classList.add("error");
    } finally {
        clearTimeout(deadline);
        busy = false;
        $("refreshButton").disabled = false;
        schedule();
    }
}

function selectLog(log) {
    activeLog = log;
    $("securityTab").setAttribute("aria-pressed", String(log === "security"));
    $("ipsTab").setAttribute("aria-pressed", String(log === "prevention"));
    renderTable();
}

$("securityTab").addEventListener("click", () => selectLog("security"));
$("ipsTab").addEventListener("click", () => selectLog("prevention"));
$("searchInput").addEventListener("input", renderTable);
$("refreshButton").addEventListener("click", refresh);
$("pauseButton").addEventListener("click", () => {
    paused = !paused;
    $("pauseButton").setAttribute("aria-pressed", String(paused));
    $("pauseButton").textContent = paused ? "Resume updates" : "Pause updates";
    if (paused) {
        clearTimeout(timer);
        if ($("connectionStatus").textContent !== "API unavailable") {
            $("connectionStatus").textContent = "Updates paused";
            $("connectionDot").className = "status-dot";
        }
    } else refresh();
});

refresh();
