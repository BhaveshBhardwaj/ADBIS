# adbis-live-client

Plug-and-play website security SDK and embeddable live defense widget for ADBIS.

This package is designed for real backend connectivity, not a frontend-only mock. It sends telemetry to your control-plane, polls real alerts, runs attack-lab scenarios, and renders live pipeline evidence.

New in v0.6.3 (feature-visible UX release):

- Honeypot detection is enabled by default for broader user visibility
- Redesigned defense console with stronger visual hierarchy and improved readability
- Dedicated feature buttons (Honeypot Trigger, AI Spike Test, Evidence Packet, Flush Queue, Inspect Sinks)
- New explicit Honeypot Signals panel and metric card to surface feature activity in real time

New in v0.6.2 (stability and operability patch):

- Runtime analysis loop optimizations for lower overhead under frequent event capture
- CLI reliability hardening (`--key=value` parsing and safer JSON input validation)
- Configurable correlation watch controls for run/attack/telemetry flows

New in v0.6.1 (widget visibility update):

- New visible widget panels: Autonomous Actions, AI Model Signals, and Integration Health
- Versioned widget title/toggle labels so UI changes are immediately obvious
- Real-time response timeline rendering beyond log-only visibility
- CLI parser reliability improvements (`--key value` and `--key=value` supported)
- CLI watch controls for run/attack/telemetry (`--watch-attempts`, `--watch-interval-ms`)

New in v0.6.0 (autonomous defense release):

- Strict production posture by default with explicit local-only demo opt-in
- Autonomous mitigation engine for high/critical threats (default action: block source IP)
- Per-site adaptive baseline scoring with transparent model components and confidence breakdown
- Browser honeypot signals (trap fields + decoy path interaction detection)
- HTTP gateway sink dispatch for Kafka/Loki/Prometheus-compatible pipelines
- Widget response timeline logs and integration sink health visibility

New in v0.5.0 (credibility release):

- Explicit mode tagging on SDK telemetry and alerts: `observed` or `synthetic`
- Demo watermark propagation in threat objects and widget rendering
- Strict production demo gating (`strictProductionMode`) with optional signed debug headers
- Evidence-based local alert payloads: `confidence_score`, `evidence`, `reason_codes`, `top_signals`
- Noise reduction via `dedup_key` and suppression window (`suppressionWindowMs`)
- Structured rationale fields: `baseline_delta`, `entity_risk_history`, `first_seen`, `last_seen`, `frequency`
- Privacy hardening with configurable redaction policy and privacy tiers
- Telemetry quality controls: adaptive sampling, offline retry queue, dropped/backpressure counters
- Incident timeline and replayable evidence packets from the SDK
- Contract artifacts export: `ADBIS_CONTRACT_SCHEMAS`, `ADBIS_TEST_FIXTURES`

## Install

```bash
npm i @bhaveshbhardwaj7/adbis-live-client
```

For local workspace testing:

```bash
npm install ./packages/adbis-live-client
```

## Website Integration (SDK)

```js
import { ADBISClient } from "@bhaveshbhardwaj7/adbis-live-client";

const adbis = new ADBISClient({
  baseUrl: "https://your-adbis-control-plane.example.com",
  authToken: "YOUR_OPERATOR_TOKEN", // required in production for /alerts polling
  entityId: "site-owner@example.com",
  siteId: "personal-site-prod",
  source: "my-personal-site",
  autoCapture: true,
  autoAcquireToken: false,
  productionMode: {
    enabled: true,
    allowDemoEndpoints: false, // explicit local opt-in only when you turn this on
    localOnlyDemoOptIn: true,
  },
  mode: "observed",
  suppressionWindowMs: 120000,
  autonomousResponse: {
    enabled: true,
    severityLevels: ["HIGH", "CRITICAL"],
    cooldownMs: 120000,
    actions: {
      blockIp: true,
      revokeToken: false,
      stepUpAuth: false,
    },
    mitigation: {
      blockIpEndpoints: [
        "https://your-adbis-control-plane.example.com/mitigation/block-ip",
        "https://your-adbis-control-plane.example.com/response/block-ip"
      ],
      requestTimeoutMs: 3500,
      retryAttempts: 1,
    },
  },
  integrationSinks: {
    enabled: true,
    retryAttempts: 1,
    timeoutMs: 3000,
    sinks: [
      {
        name: "kafka-http-gateway",
        type: "kafka",
        endpoint: "https://telemetry-gateway.example.com/kafka/events",
        channels: ["telemetry", "threat", "response"],
      },
      {
        name: "prometheus-push-gateway",
        type: "prometheus",
        endpoint: "https://metrics-gateway.example.com/adbis/push",
        channels: ["telemetry", "response"],
      },
    ],
  },
  honeypot: {
    enabled: true,
    trapFieldSelectors: ["input[name='website']", "input[data-adbis-honeypot='true']"],
    decoyPaths: ["/admin-backup", "/internal/finance/export"],
  },
  privacyTier: "balanced",
  redaction: {
    stripQueryParams: true,
    stripSecretTokens: true,
  },
  autoThreatAnalysis: true,
  autoCollectNetwork: true,
  autoCollectPerformance: true,
});

adbis.on("threat", (event) => {
  console.log(`[${event.severity}] ${event.alert_id} risk=${event.risk_score} confidence=${event.confidence_score}`);
  if (event.risk_score > 80) {
    // Your custom escalation hook.
    console.warn("High risk event detected", event);
  }
});

adbis.on("breach", (event) => {
  console.error("REAL-TIME DATA BREACH SIGNAL", event);
});

adbis.on("response", (result) => {
  console.log("Autonomous action", result.status, result.action_type, result.target_ip || "n/a");
});

adbis.on("integration:status", (status) => {
  console.log("Integration sinks", status);
});

adbis.on("error", (error) => {
  console.error("ADBIS client error", error);
});

await adbis.connect();

// Optional custom app events (SDK runs fully automated even without this)
adbis.track({
  event_type: "admin_login",
  resource: "/admin/login",
  sensitivity: "high",
  access_count: 1,
  session_cookie_hash: "cookie-abc-123",
  browser_dna: "custom-browser-dna-hash",
  behavior_velocity: 4.1,
  behavior_anomaly_score: 0.78,
});

const timeline = adbis.getIncidentTimeline();
const packet = adbis.buildEvidencePacket();
console.log(timeline, packet);
```

## Credibility Features (v0.5.0)

- `mode` field on each telemetry event (`observed` / `synthetic`)
- `demo_watermark` on synthetic alerts
- `confidence_score`, `reason_codes`, `top_signals`, `evidence`
- `dedup_key`, `suppression_window_ms`, `first_seen`, `last_seen`, `frequency`
- `baseline_delta`, `entity_risk_history`, `technique_tags`
- `getIncidentTimeline(correlationId?)` and `buildEvidencePacket(alertOrId?)`
- `getBackpressureMetrics()` for dropped/sampled/queued telemetry tracking

Contract exports:

```js
import { ADBIS_CONTRACT_SCHEMAS, ADBIS_TEST_FIXTURES } from "@bhaveshbhardwaj7/adbis-live-client";
```

## Autonomous Defense Features (v0.6.0)

- High/critical threat events automatically evaluate mitigation policy.
- Default autonomous action is source IP block using configured endpoint fallback list.
- Response actions are deduplicated and cooled down (`cooldownMs`, `dedupWindowMs`) to prevent over-triggering.
- Every action attempt emits `response` and is written into timeline/evidence packets.

## No-Demo Production Posture (default)

- Demo endpoints are blocked by default.
- To use demos intentionally, set explicit local opt-in:

```js
const adbis = new ADBISClient({
  baseUrl: "http://localhost:8000",
  productionMode: {
    enabled: true,
    allowDemoEndpoints: true,
    localOnlyDemoOptIn: true,
  },
});
```

If you keep strict mode on and do not opt in, widget demo buttons are disabled and demo API calls fail closed.

## HTTP Integration Sinks

The SDK can forward telemetry, threats, and response actions to HTTP gateways backing Kafka/Loki/Prometheus pipelines.

- `integrationSinks.enabled`: enable sink fan-out
- `integrationSinks.sinks[].channels`: choose `telemetry`, `threat`, and/or `response`
- `integrationSinks.sinks[].retryAttempts` and `timeoutMs`: per-sink reliability controls

Use `client.getIntegrationHealth()` to inspect sink success/failure counters at runtime.

## Honeypot Signal Capture

- Trap fields in forms are detected and marked as `honeypot_trap_triggered`.
- Decoy path access via browser fetch is tagged as `honeypot_decoy_access`.
- Honeypot hits are scored as high-confidence risk signals and included in reason codes/evidence.

## Zero-manual automatic mode

No manual ingest calls are required. As soon as `connect()` runs, the SDK automatically:

- captures browser host telemetry continuously,
- performs local real-time risk analysis,
- emits `analysis`, `threat`, and `breach` events,
- ships telemetry to backend `/telemetry/batch`,
- polls backend `/alerts` for server-side detections.

This gives automatic threat visibility on the website without manual event wiring.

### What autoCapture tracks by default

- UI clicks
- Form submits
- JavaScript runtime errors
- Unhandled promise rejections
- online/offline transitions
- page visibility changes
- automatic host snapshots (memory/visibility/connectivity)
- network request failures and exceptions
- performance anomalies (slow resource/long tasks)

These are shipped to `/telemetry/batch` on your ADBIS control-plane.

### 2FA challenge API from SDK

```js
const challenge = await adbis.requestTwoFactorChallenge({
  entityId: "site-owner@example.com",
  riskScore: 88,
  reason: "high_risk_login",
});

const verified = await adbis.verifyTwoFactorChallenge({
  challengeId: challenge.challenge_id,
  otpCode: "123456",
});

console.log(verified);
```

## One-Call Website Widget (recommended)

```js
import { installADBISProtection } from "@bhaveshbhardwaj7/adbis-live-client";

const { client, widget } = installADBISProtection({
  baseUrl: "https://your-adbis-control-plane.example.com",
  authToken: "YOUR_OPERATOR_TOKEN", // production
  entityId: "owner@mysite.com",
  title: "ADBIS Defense Console",
  autoCapture: true,
  attackEntityId: "owner@mysite.com",
  attackScenario: "lotl_powershell",
  mount: "body",
});

// Optional: custom application events
client.track({
  event_type: "checkout_attempt",
  resource: "/checkout",
  sensitivity: "medium",
});
```

Widget capabilities:

- Floating live defense console (works on any website)
- Real-time threat stream from `/alerts`
- Pipeline counters from correlation summaries
- One-click live feed test (`/demo/realtime/run`)
- One-click attack lab (`/demo/attack/run`)
- Connection health checks and defense logs

## Direct Widget API

```js
import { createShieldWidget } from "@bhaveshbhardwaj7/adbis-live-client";

const widget = createShieldWidget({
  baseUrl: "http://localhost:8000",
  autoStart: false,
  entityId: "site-owner@example.com",
});

widget.mount("#adbis-root");
await widget.start();
await widget.runAttackDemo({ scenario: "credential_stuffing" });
```

## SDK API Quick Reference

```js
import {
  ADBISClient,
  ADBISShieldWidget,
  createClient,
  createShieldWidget,
  installADBISProtection,
  health,
  runRealtimeDemo,
  runAttackDemo,
  getCorrelationSummary,
} from "@bhaveshbhardwaj7/adbis-live-client";
```

## CLI usage

```bash
adbis-live status
adbis-live run --source github_events --max-events 30 --watch
adbis-live attack --scenario lotl_powershell --entity-id user@site --max-events 10 --watch
adbis-live summary <correlation-id>
# tune watch behavior when waiting for correlation audit activity
adbis-live run --source github_events --watch --watch-attempts 40 --watch-interval-ms 750
```

## CLI Feature Map (frontend and website parity)

Health and pipeline demo:

```bash
adbis-live status
adbis-live run --source github_events --max-events 25 --watch
adbis-live attack --scenario data_exfiltration_burst --entity-id owner@mysite.com --watch
adbis-live summary <correlation-id>
adbis-live replay <incident-id>
```

Manual ingest with cookie, DNA, and behavior inputs:

```bash
adbis-live telemetry \
  --event-type bulk_download \
  --resource finance/payroll_2026_master.xlsx \
  --sensitivity high \
  --access-count 2200 \
  --cookie-hash cookie-ops-001 \
  --browser-dna win11-chrome-en \
  --device-fingerprint workstation-22 \
  --behavior-velocity 5.2 \
  --behavior-score 0.86 \
  --failed-2fa 2 \
  --watch \
  --watch-attempts 30 \
  --watch-interval-ms 800
```

Alerts and breach review:

```bash
adbis-live alerts --severity HIGH --limit 50 --token <JWT>
adbis-live alerts --severity CRITICAL --limit 50 --token <JWT>
```

Policy operations:

```bash
adbis-live policy-list --token <JWT>
adbis-live policy-create --name strict-prod --high-auto true --critical-auto true --exfil true --honeypot true --token <JWT>
adbis-live policy-update <policy-id> --high-auto true --critical-auto true --exfil true --honeypot true --token <JWT>
```

Honeypot operations:

```bash
adbis-live honeypot-list --token <JWT>
adbis-live honeypot-create --resource finance/decoy_payroll_2026.csv --trigger salary --token <JWT>
adbis-live honeypot-engagements <lure-id> --token <JWT>
```

Data export and import:

```bash
adbis-live export --entity alerts --limit 100 --token <JWT>
adbis-live import-validate --entity alerts --records-json '[{"alert_id":"x","entity_id":"u","risk_score":82,"severity":"HIGH","model_scores":{},"deviations":{}}]' --token <JWT>
adbis-live import-run --entity alerts --records-json '[{"alert_id":"x","entity_id":"u","risk_score":82,"severity":"HIGH","model_scores":{},"deviations":{}}]' --token <JWT>
adbis-live import-status <migration-id> --token <JWT>
```

2FA challenge lifecycle:

```bash
adbis-live mfa-challenge --entity-id owner@mysite.com --risk-score 90 --cookie-hash cookie-ops-001 --browser-dna win11-chrome-en --device-fingerprint workstation-22 --token <JWT>
adbis-live mfa-status <challenge-id> --token <JWT>
adbis-live mfa-verify --challenge-id <challenge-id> --otp 123456 --cookie-hash cookie-ops-001 --browser-dna win11-chrome-en --device-fingerprint workstation-22
```

## Backend Prerequisites

- Control-plane must be reachable by your website.
- Required endpoints:
  - `POST /telemetry/batch`
  - `GET /alerts` (requires auth in production)
  - `GET /health`
- Optional demo endpoints for showcase:
  - `POST /demo/realtime/run`
  - `POST /demo/attack/run`
  - `GET /demo/correlation/{correlation_id}`
- Configure CORS on your control-plane for your website domain.

## Production Notes

- Do not rely on auto token acquisition in production.
- Always provide a real JWT or API token for alert polling.
- Keep `autoCapture` enabled to feed behavior signals continuously.
- Use your own escalation hooks on high-risk threats (`threat` event listener).
- Treat detection as high-confidence real-time detection, not a guarantee of all possible breach patterns.

## Publish to npm

```bash
cd packages/adbis-live-client
npm version patch
npm publish --access public
```

## Build npm tarball

```bash
cd packages/adbis-live-client
npm pack
```
