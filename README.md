# ADBIS (Autonomous Defense & Behavior Insight System)

ADBIS is an edge-first threat detection platform featuring a lightweight, machine-learning-enabled client for real-time behavior anomaly detection and security telemetry in the browser.

## Packages

### [ADBIS Live Client](./packages/adbis-live-client) (`@bhaveshbhardwaj7/adbis-live-client`)

A zero-dependency JavaScript SDK for real-time edge threat detection, anomaly scoring, and local MITRE ATT&CK heuristics.

- **Local ML Inference:** Implements a pure-JS `MicroLSTMScorer` for temporal sequence anomaly detection without bloated ML libraries like TensorFlow.js.
- **Zero Dependencies:** Keeps bundle sizes strictly minimal for production frontends.
- **Live Defense Console:** Includes a built-in UI widget to visualize threat streams, AI reasoning models, and integration health.

#### Installation

```bash
npm install @bhaveshbhardwaj7/adbis-live-client
```

#### Usage

```javascript
import { installADBISProtection } from "@bhaveshbhardwaj7/adbis-live-client";

// Initialize the client and the interactive defense widget
const { client, widget } = installADBISProtection({
  mount: document.body,
  autoStart: true,
  siteId: "my-frontend-application"
});
```
# ADBIS MVP Backend

Python monorepo implementing the ADBIS MVP backend vertical slice:
telemetry ingest -> profile update -> anomaly scoring -> AI reasoning -> response -> audit chain.

## Hackathon demo highlights

- Live real-data ingestion source: GitHub public events API (`/demo/realtime/run`)
- Live attack-lab simulation endpoint: (`/demo/attack/run`)
- Host real telemetry script: active network flow ingestion from your machine (`scripts/realtime_data_ingest.py`)
- Real-time visual console: `GET /smoke-ui`
- Correlation-level evidence endpoint: `GET /demo/correlation/{correlation_id}`
- Immutable proof trail: BAT hash chain in `audit_records`
- npm-style plugin package and CLI: `packages/adbis-live-client`

## Quick start

1. Copy environment:
   - `Copy-Item .env.example .env`
2. Start infrastructure and services:
   - `docker compose up --build`
3. API base:
   - `http://localhost:8000`
4. Metrics:
   - `http://localhost:8000/metrics`
5. Live console:
   - `http://localhost:8000/smoke-ui`

## Services

- `control-plane`: public APIs and orchestration
- `ingestion`: telemetry validation/enrichment/publish
- `bdp`: profile baseline updates
- `rtade`: hybrid anomaly scoring and alert generation
- `arl`: OpenAI reasoning and enrichment fallback
- `ards`: Keycloak + Kubernetes containment actions
- `bat`: append-only hash-chain audit writer
- `shared/contracts`: canonical event contracts

## Testing

- `pytest -q`

## Real-data demo runbook

### Option A: One-click API demo (real external feed)

```powershell
Invoke-RestMethod -Uri http://localhost:8000/demo/realtime/run -Method Post -ContentType "application/json" -Body '{"source":"github_events","max_events":25}'
```

### Option B: Host network telemetry (real local data)

```powershell
py -3 scripts/realtime_data_ingest.py --source network --max-events 25 --iterations 3 --interval-seconds 2
```

### Option C: Real-time dashboard

1. Open `http://localhost:8000/smoke-ui`
2. Click `Run Real-Time Demo`
3. Show the correlation ID and stage counters updating live
4. Open `/demo/correlation/{correlation_id}` to show raw audit-backed proof JSON

## npm client / plugin package

Install local package:

```bash
npm install ./packages/adbis-live-client
```

Run CLI:

```bash
adbis-live status
adbis-live run --source github_events --max-events 30 --watch
adbis-live attack --scenario lotl_powershell --entity-id user@site --max-events 10 --watch
adbis-live summary <correlation-id>
```

Use as website SDK:

```js
import { ADBISClient } from "adbis-live-client";

const adbis = new ADBISClient({
   baseUrl: "http://localhost:8000",
   authToken: "YOUR_OPERATOR_TOKEN",
   entityId: "owner@mysite.com",
   autoCapture: true,
});

await adbis.connect();
```

Use as one-call embeddable widget:

```js
import { installADBISProtection } from "adbis-live-client";

installADBISProtection({
   baseUrl: "http://localhost:8000",
   authToken: "YOUR_OPERATOR_TOKEN",
   entityId: "owner@mysite.com",
   title: "ADBIS Defense Console",
   autoCapture: true,
});
```

## Notes

- Hyperledger Fabric sink is pluggable but deferred in MVP.
- LSTM/GNN adapters are contract-complete and mocked by default.
