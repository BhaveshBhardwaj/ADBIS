export function createDashboardDocument(options) {
    return `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${escapeHtml(options.title)}</title>
    <style>
      :root {
        color-scheme: dark;
        --bg: #04121d;
        --panel: rgba(9, 27, 44, 0.92);
        --line: #1f4662;
        --accent: #3dd7ff;
        --ok: #49d17d;
        --warn: #ffbf5c;
        --danger: #ff6e62;
        --text: #e8f5ff;
        --muted: #96b5ca;
      }
      * { box-sizing: border-box; }
      body {
        margin: 0;
        font-family: "IBM Plex Sans", "Segoe UI", sans-serif;
        background:
          radial-gradient(circle at top right, rgba(61, 215, 255, 0.14), transparent 32%),
          linear-gradient(180deg, #071c2d, var(--bg));
        color: var(--text);
      }
      .layout {
        display: grid;
        grid-template-columns: 340px 1fr;
        gap: 18px;
        min-height: 100vh;
        padding: 18px;
      }
      .panel {
        background: var(--panel);
        border: 1px solid var(--line);
        border-radius: 18px;
        box-shadow: 0 22px 44px rgba(0, 0, 0, 0.25);
      }
      .sidebar {
        padding: 18px;
      }
      .title {
        margin: 0 0 10px;
        font-size: 26px;
        line-height: 1.05;
      }
      .subtitle {
        color: var(--muted);
        margin-bottom: 18px;
        font-size: 14px;
      }
      .metrics {
        display: grid;
        gap: 10px;
      }
      .metric {
        padding: 14px;
        border-radius: 14px;
        border: 1px solid rgba(61, 215, 255, 0.18);
        background: rgba(3, 18, 30, 0.65);
      }
      .metric small {
        color: var(--muted);
        display: block;
        margin-bottom: 6px;
      }
      .metric strong {
        font-size: 24px;
      }
      .content {
        padding: 18px;
        display: grid;
        gap: 18px;
      }
      .strip {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 12px;
      }
      .card {
        padding: 16px;
        border-radius: 16px;
        background: rgba(5, 18, 29, 0.75);
        border: 1px solid rgba(150, 181, 202, 0.14);
      }
      .card h3 {
        margin: 0 0 12px;
        font-size: 14px;
        letter-spacing: 0.05em;
        text-transform: uppercase;
        color: var(--muted);
      }
      .list {
        display: grid;
        gap: 10px;
      }
      .alert, .action {
        padding: 14px;
        border-radius: 14px;
        background: rgba(255, 255, 255, 0.03);
        border: 1px solid rgba(255, 255, 255, 0.06);
      }
      .badge {
        display: inline-flex;
        align-items: center;
        padding: 3px 9px;
        border-radius: 999px;
        font-size: 12px;
        font-weight: 700;
      }
      .critical { background: rgba(255, 110, 98, 0.18); color: #ffd2cd; }
      .high { background: rgba(255, 191, 92, 0.18); color: #ffe0a6; }
      .medium { background: rgba(61, 215, 255, 0.18); color: #b7f3ff; }
      .low { background: rgba(73, 209, 125, 0.18); color: #c7ffd9; }
      .dim { color: var(--muted); }
      .row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
      }
      .grid2 {
        display: grid;
        grid-template-columns: 1.2fr 1fr;
        gap: 18px;
      }
      code {
        color: #8fe9ff;
        font-family: "IBM Plex Mono", monospace;
      }
      button {
        border: 0;
        border-radius: 10px;
        background: linear-gradient(135deg, #0d6c85, #149870);
        color: white;
        padding: 10px 12px;
        cursor: pointer;
        font-weight: 700;
      }
      @media (max-width: 980px) {
        .layout, .grid2, .strip {
          grid-template-columns: 1fr;
        }
      }
    </style>
  </head>
  <body>
    <div class="layout">
      <aside class="panel sidebar">
        <h1 class="title">${escapeHtml(options.title)}</h1>
        <div class="subtitle">Real-time detection and response console for admin misuse, exfiltration, and containment.</div>
        <div class="metrics">
          <div class="metric"><small>Open Alerts</small><strong id="metric-alerts">0</strong></div>
          <div class="metric"><small>Actions Executed</small><strong id="metric-actions">0</strong></div>
          <div class="metric"><small>Last Event</small><strong id="metric-last">none</strong></div>
        </div>
      </aside>
      <main class="content">
        <section class="strip">
          <div class="card"><h3>Stream Health</h3><div id="health-state">Awaiting snapshot...</div></div>
          <div class="card"><h3>Containment</h3><div id="containment-state">Waiting for actions...</div></div>
          <div class="card"><h3>Coverage</h3><div>Trusted IP resolution, alert evidence, rollback-ready actions, and live updates.</div></div>
        </section>
        <section class="grid2">
          <div class="card">
            <div class="row"><h3>Live Alerts</h3><span class="dim" id="alert-count">0 total</span></div>
            <div class="list" id="alerts"></div>
          </div>
          <div class="card">
            <div class="row"><h3>Action Log</h3><span class="dim" id="action-count">0 total</span></div>
            <div class="list" id="actions"></div>
          </div>
        </section>
      </main>
    </div>
    <script type="module">
      const refs = {
        alerts: document.getElementById("alerts"),
        actions: document.getElementById("actions"),
        alertCount: document.getElementById("alert-count"),
        actionCount: document.getElementById("action-count"),
        metricAlerts: document.getElementById("metric-alerts"),
        metricActions: document.getElementById("metric-actions"),
        metricLast: document.getElementById("metric-last"),
        healthState: document.getElementById("health-state"),
        containmentState: document.getElementById("containment-state"),
      };

      function sevClass(value) {
        return String(value || "LOW").toLowerCase();
      }

      function render(snapshot) {
        const alerts = Array.isArray(snapshot.alerts) ? snapshot.alerts : [];
        const actions = Array.isArray(snapshot.actions) ? snapshot.actions : [];
        refs.alertCount.textContent = \`\${alerts.length} total\`;
        refs.actionCount.textContent = \`\${actions.length} total\`;
        refs.metricAlerts.textContent = String(alerts.length);
        refs.metricActions.textContent = String(actions.filter((item) => item.status === "executed").length);
        refs.metricLast.textContent = snapshot.health?.lastEventAt ? new Date(snapshot.health.lastEventAt).toLocaleTimeString() : "none";
        refs.healthState.textContent = \`\${snapshot.health?.status || "unknown"} | lag=\${snapshot.health?.streamLagMs || 0}ms\`;
        refs.containmentState.textContent = actions[0]
          ? \`\${actions[0].type} -> \${actions[0].status}\`
          : "Waiting for actions...";

        refs.alerts.innerHTML = alerts.slice(0, 12).map((alert) => \`
          <article class="alert">
            <div class="row">
              <span class="badge \${sevClass(alert.severity)}">\${alert.severity}</span>
              <span class="dim">risk \${alert.riskScore} conf \${Math.round((alert.confidence || 0) * 100)}%</span>
            </div>
            <div style="margin-top: 10px;"><strong>\${alert.actor?.userId || "unknown"}</strong> from <code>\${alert.sourceIp || "unresolved"}</code></div>
            <div class="dim" style="margin-top: 8px;">\${(alert.reasons || []).join(", ")}</div>
            <div style="margin-top: 8px;">\${(alert.evidence || []).slice(0, 4).map((item) => \`<div><code>\${item}</code></div>\`).join("")}</div>
          </article>
        \`).join("");
        refs.actions.innerHTML = actions.slice(0, 16).map((action) => \`
          <article class="action">
            <div class="row">
              <strong>\${action.type}</strong>
              <span class="dim">\${action.status}</span>
            </div>
            <div class="dim" style="margin-top: 8px;">mode=\${action.mode} target=\${action.target || "n/a"}</div>
            <div style="margin-top: 8px;">\${action.reason}</div>
          </article>
        \`).join("");
      }

      async function bootstrap() {
        const snapshotResponse = await fetch(${JSON.stringify(options.snapshotUrl)});
        render(await snapshotResponse.json());
        const stream = new EventSource(${JSON.stringify(options.streamUrl)});
        stream.addEventListener("snapshot", (event) => {
          render(JSON.parse(event.data));
        });
      }

      bootstrap().catch((error) => {
        refs.healthState.textContent = error.message || String(error);
      });
    </script>
  </body>
</html>`;
}
function escapeHtml(value) {
    return value
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
}
//# sourceMappingURL=index.js.map