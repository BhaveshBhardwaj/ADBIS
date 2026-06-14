# ADBIS: Advanced Data Breach Detection & Incident Response System

Welcome to **ADBIS v2.0.0 (Production Grade)**, a robust, real-time data breach detection and incident response framework. ADBIS empowers platforms to automatically identify, block, and analyze anomalous activity such as data exfiltration, impossible travel, and bot-driven attacks.

## What's New in v2.0.0

The entire stack has been upgraded from an in-memory proof-of-concept to a highly scalable, production-grade security suite:

1. **Persistent Storage Options**
   - Pluggable `StorageAdapter` design.
   - Built-in `SQLiteStorageAdapter` ensuring ZERO data loss on restart and reliable historical query support.
   - Full persistence for telemetry, alerts, and automated actions.

2. **Advanced Heuristics Engine**
   - True sliding time-window decay using time bounds instead of raw counters.
   - Genuine **Impossible Travel** detection with exact Haversine distance tracking and kph velocity thresholds.
   - Weighted risk scoring and signal correlation bonuses (e.g., overlapping IP drift with impossible travel).

3. **Hardened SDK (Live Client)**
   - Replaced fragile monkey-patching of `fetch` with robust, un-detectable `Proxy` interceptions.
   - Telemetry queue batching featuring exponential backoff retries.
   - `navigator.sendBeacon` fallback for `visibilitychange` guaranteeing critical events aren't dropped when users navigate away.
   - Full XSS mitigations, including sanitized payload formatting within the dashboard.

4. **Security Testing Suite (DAST & SAST)**
   - Automated dynamic attack simulation via `adbis-sentinel scan`.
   - Local Static Application Security Testing (SAST) via `adbis-sentinel analyze` to find leaked API keys, unsafe origins, and privacy misconfigurations in user code.

5. **Rule-Based Policy Engine**
   - Move beyond basic severity mapping.
   - Custom `PolicyRule` configurations using specific operators (`eq`, `contains_any`, `gt`, etc.) to trigger precise `PolicyActionType`s.
   - Actions support automatic expiries for rolling blocklists.

5. **Security & Multi-Tenancy Layer**
   - Hardened Control Plane with `@fastify/rate-limit`.
   - API Key authentication enforced across critical incident response endpoints.
   - Native multi-tenancy context isolation using `tenantId` tracking.

## Monorepo Architecture

ADBIS is split into 4 core packages:

- **`@bhaveshbhardwaj7/adbis-shared`**: Core types, unified `StorageAdapter` and `EventBus` contracts, Haversine utilities, and the rule-evaluation engine.
- **`@bhaveshbhardwaj7/adbis-control-plane`**: The backend state machine featuring Fastify endpoints, SQLite persistence, and Webhook dispatching.
- **`@bhaveshbhardwaj7/adbis-live-client`**: The embeddable zero-trust SDK designed to collect telemetry, inject DOM honeytokens, and manage the shielded UI widget.
- **`@bhaveshbhardwaj7/adbis-dashboard`**: A zero-build-step, dependency-free interactive HTML monitoring dashboard with SSE streams and alert acoustics.

## Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Build the workspace
npm run build --workspaces

# 3. Test the framework
npx vitest run
```

*For more details, see the individual package READMEs.*
