const ALERTS_API = 'http://127.0.0.1:3000/api/alerts';
const STATS_API  = 'http://127.0.0.1:3000/api/stats';

let reportedAlerts  = new Set();

// ── Fetch real-time sentinel stats ────────────────────────────────────────────
// Polls  GET /api/stats  which returns:
//   { proofs_verified: <u64>, threats_mitigated: <u64> }
// Both values are AtomicU64 counters incremented by the Sentinel's Plonky3
// verifier — no estimation, no randomness.
async function fetchStats() {
    try {
        const res   = await fetch(STATS_API);
        if (!res.ok) throw new Error(`Stats API ${res.status}`);
        const stats = await res.json();

        document.getElementById('proofs-count').textContent  = stats.proofs_verified;
        document.getElementById('agents-count').textContent  =
            stats.proofs_verified > 0 ? '1' : '0';
    } catch (err) {
        console.warn('[ZkPulse] /api/stats unreachable — Sentinel may be offline.', err);
    }
}

// ── Fetch and render threat alerts ────────────────────────────────────────────
async function fetchAlerts() {
    try {
        const res    = await fetch(ALERTS_API);
        if (!res.ok) throw new Error(`Alerts API ${res.status}`);
        const alerts = await res.json();

        const tbody = document.getElementById('alerts-body');

        alerts.forEach(alert => {
            // Deduplicate by cryptographic identity: timestamp + PID
            const alertId = `${alert.timestamp}-${alert.pid}`;
            if (reportedAlerts.has(alertId)) return;
            reportedAlerts.add(alertId);

            const tr = document.createElement('tr');
            tr.className = 'threat-row';

            const time        = new Date(alert.timestamp * 1000).toLocaleTimeString();
            const memFormatted = (alert.memory_peak / 1024 / 1024).toFixed(2) + ' MB';

            tr.innerHTML = `
                <td>${time}</td>
                <td>${alert.pid}</td>
                <td style="color: var(--danger)">${memFormatted}</td>
                <td>${alert.reason}</td>
                <td><span class="badge kill">${alert.action_taken}</span></td>
            `;

            // Most-recent threat at top
            tbody.insertBefore(tr, tbody.firstChild);
        });

        // threats-count tracks the local SET size — stays consistent with dedup logic
        document.getElementById('threats-count').textContent = reportedAlerts.size;

    } catch (err) {
        console.warn('[ZkPulse] /api/alerts unreachable — Sentinel may be offline.', err);
    }
}

// ── Polling ───────────────────────────────────────────────────────────────────
// Stats and alerts polled independently so a slow alert fetch never stalls the
// proof counter display.
setInterval(fetchStats,  1000);
setInterval(fetchAlerts, 1000);

// Immediate fetch on page load
fetchStats();
fetchAlerts();
