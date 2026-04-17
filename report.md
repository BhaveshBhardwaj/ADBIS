# ADBIS MVP Validation Report

Date: 2026-04-16
Project Root: C:/Users/bhard/OneDrive/Desktop/bvp

## 1. Executive Summary

This report captures the full validation workflow performed on the ADBIS MVP backend:

- Git repository initialized and pushed to GitHub.
- Local virtual environment removed; project executed using global Python.
- Dependencies installed globally.
- Automated tests executed successfully.
- Full Docker Compose stack built and launched.
- Live runtime smoke test executed against health and ingest endpoints.
- End-to-end data flow validated in Postgres, Redis, and Elasticsearch.
- A lightweight browser UI was added for self-service testing.

Overall outcome: **System is working end-to-end for the tested flow.**

## 2. Scope of Work Performed

### 2.1 Repository and Setup

- Updated `.gitignore` with broader Python/dev ignore patterns.
- Initialized git in local folder, created initial commit, and pushed to remote GitHub repository.
- Confirmed branch tracking on `main`.

### 2.2 Runtime Environment

- Removed local `.venv` (workspace-local environment).
- Verified use of global interpreter:
  - Python 3.13.7
  - pip 26.0.1
- Installed project dependencies globally via:
  - `pip install .[dev]`

### 2.3 Test and Runtime Validation

- Ran project tests with global Python.
- Built and started all services with Docker Compose.
- Called `/health` and `/telemetry/ingest`.
- Queried downstream data stores by returned `correlation_id`.

### 2.4 UI Addition for Self-Testing

- Added browser test page endpoint:
  - `GET /smoke-ui`
- Added dev-only pipeline report endpoint:
  - `GET /smoke/pipeline/{correlation_id}`
- Re-ran tests after code changes.
- Rebuilt `control-plane` and validated new endpoints.

## 3. Automated Test Results

### 3.1 Command

```powershell
py -3 -m pytest -q
```

### 3.2 Output

```text
.......                                                                  [100%]
7 passed in 19.64s
```

After UI-related changes, tests were run again:

```text
.......                                                                  [100%]
7 passed in 26.21s
```

### 3.3 Result

- Pass: 7
- Fail: 0
- Status: **PASS**

## 4. Containerized Runtime Validation

### 4.1 Docker Tooling

```text
Docker version 28.5.1, build e180ab8
Docker Compose version v2.40.3-desktop.1
```

### 4.2 Stack Startup

Command used:

```powershell
docker compose up --build -d
```

Observed result: images built and all services started (compose reported full set running).

Key services observed running:

- control-plane (port 8000)
- ingestion
- bdp
- rtade
- arl
- ards
- bat
- learning
- postgres (5432)
- redis (6379)
- kafka/redpanda (9092)
- elasticsearch (9200)
- keycloak (8080)
- prometheus (9090)
- grafana (3000)

Status: **RUNNING**

## 5. Live Smoke Test Evidence

### 5.1 Health Check

Request:

```http
GET http://localhost:8000/health
```

Observed response:

```json
{"status":"ok","timestamp":"2026-04-15T19:20:22.581103+00:00"}
```

Status: **PASS**

### 5.2 Ingest API Check

Request:

```http
POST http://localhost:8000/telemetry/ingest
```

Payload sent:

```json
{"source":"auth-log","user_id":"m.patel@corp.com","ip":"185.72.100.45","user_agent":"Mozilla/5.0","event_type":"file_read","resource":"hr/salary_2026.xlsx","sensitivity":"high","access_count":120,"timestamp":"2026-04-15T19:22:24.5510644Z","geo":"Moscow, RU"}
```

Observed response:

```json
{"status":"accepted","dedupe_key":"bfd64e2d7f482c990ff8a51fde43965b95b94e7cff0fea83e0edf0f981e54d85","correlation_id":"50809e23-4c91-49b5-96a4-e9b8946cefe3"}
```

HTTP status: `200`

Status: **PASS**

## 6. Downstream Data Verification (Same Correlation ID)

Correlation ID used for verification:

```text
50809e23-4c91-49b5-96a4-e9b8946cefe3
```

### 6.1 Postgres (alerts)

Observed row:

- id: `ALT-cfaa3f4b-a8e1-4b52-8781-d1e02cf56a6f`
- entity_id: `m.patel@corp.com`
- risk_score: `42`
- severity: `MEDIUM`
- correlation_id: `50809e23-4c91-49b5-96a4-e9b8946cefe3`

Status: **PASS**

### 6.2 Postgres (audit_records)

Observed row:

- event_type: `alerts.generated`
- correlation_id: `50809e23-4c91-49b5-96a4-e9b8946cefe3`
- record_hash prefix: `4c1b7e3cfe58e8dc`
- prev_hash prefix: `f42bcb06907d6391`

Status: **PASS**

### 6.3 Redis (profile)

Observed key:

- `profile:m.patel@corp.com`

Observed profile fields included:

- `event_count`: 6
- `avg_access_count`: 250.0
- `geo_histogram`: Moscow, RU = 6
- `sensitivity_distribution`: high = 6
- `sequence_window`: contains recent event history

Status: **PASS**

### 6.4 Elasticsearch (alerts index)

Query matched `correlation_id` and returned one hit in `adbis-alerts`.

Observed values included:

- alert_id: `ALT-cfaa3f4b-a8e1-4b52-8781-d1e02cf56a6f`
- risk_score: 42
- severity: MEDIUM
- reason: `high_sensitivity_access`

Status: **PASS**

### 6.5 Elasticsearch (audit index)

Query matched `correlation_id` and returned one hit in `adbis-audit`.

Observed values included:

- event_type: `alerts.generated`
- record_hash and prev_hash persisted

Status: **PASS**

## 7. UI Implementation Report

### 7.1 Added Artifacts

1. `services/control_plane/main.py`

- Added `GET /smoke-ui` to serve browser test page.
- Added `GET /smoke/pipeline/{correlation_id}` for simplified report retrieval.
- Added environment guard for smoke endpoint:
  - Enabled only when `app_env` in `{dev, local, test}`.

2. `services/control_plane/smoke_ui.html`

- Simple browser-based test UI with:
  - Health check button
  - Telemetry ingest form
  - Ingest submit button
  - Correlation ID display
  - Output panel with request/response/pipeline data
- Polls pipeline report endpoint briefly after ingest to display downstream output.

### 7.2 Validation of New Endpoints

- `GET /smoke-ui` returned HTTP 200.
- `GET /smoke/pipeline/test-correlation` returned:

```json
{"correlation_id":"test-correlation","alerts":[],"audit":[]}
```

Status: **PASS**

## 8. Notable Runtime Notes

1. During immediate calls after container restart, transient connection-closed errors occurred while the app was still booting.
   - Resolved by retrying after startup completed.

2. PowerShell showed a one-time `Invoke-WebRequest` script execution warning.
   - Accepted in-session (`A`) to continue.

3. Global pip install reported unrelated dependency warnings from `torch-geometric` packages in the global environment.
   - These did not block this project's tests or runtime validation.

## 9. Reproduction Commands

### 9.1 Tests

```powershell
py -3 -m pytest -q
```

### 9.2 Start stack

```powershell
docker compose up --build -d
```

### 9.3 Health

```powershell
Invoke-RestMethod -Uri http://localhost:8000/health -Method Get
```

### 9.4 Open UI

```text
http://localhost:8000/smoke-ui
```

### 9.5 Stop stack

```powershell
docker compose down
```

## 10. Final Conclusion

The ADBIS MVP backend is operational for the validated path:

- Build: PASS
- Tests: PASS
- API health: PASS
- Telemetry ingest: PASS
- Downstream persistence and indexing: PASS
- Self-service UI for manual smoke testing: PASS

No blocking errors were observed in the validated workflow.

## 11. Hackathon-Grade Real-Time Proof Enhancements (2026-04-16)

To strengthen demo credibility and eliminate "frontend-only" concerns, the following real-time capabilities were added:

1. Real-data demo API (`POST /demo/realtime/run`)
  - Pulls live events from GitHub public events feed.
  - Ingests all events into telemetry pipeline under one correlation ID.
  - Returns pipeline summary with counts for alerts, enrichments, responses, and audit records.

2. Correlation evidence endpoint (`GET /demo/correlation/{correlation_id}`)
  - Provides a single source of truth for stage-by-stage pipeline output.
  - Includes severity distribution and response action status distribution.

3. Ingest correlation pinning
  - `POST /telemetry/ingest` and `POST /telemetry/batch` now accept optional `correlation_id` query parameter.
  - Enables deterministic tracing of multi-event scenarios.

4. Full-chain audit enrichment capture
  - BAT now persists `alerts.enriched` events in addition to generated alerts and responses.
  - Makes explanation layer visible in immutable audit trail.

5. Upgraded live web interface (`/smoke-ui`)
  - Added one-click live source run, correlation watch, metrics cards, and stage tables.
  - Displays backend-derived summary and raw proof JSON.

6. Host-side real telemetry script (`scripts/realtime_data_ingest.py`)
  - Supports real local network flow ingestion (`netstat`) and real external event feed ingestion.
  - Prints correlation-linked summary for immediate verification.

7. npm plugin-style package (`packages/adbis-live-client`)
  - JS SDK functions: health, runRealtimeDemo, getCorrelationSummary.
  - CLI tool: `adbis-live` with `status`, `run`, and `summary` commands.

These additions make the demo defensible as a working backend system with live APIs, real event sources, and verifiable end-to-end execution.
