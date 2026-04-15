# ADBIS MVP Backend

Python monorepo implementing the ADBIS MVP backend vertical slice:
telemetry ingest -> profile update -> anomaly scoring -> AI reasoning -> response -> audit chain.

## Quick start

1. Copy environment:
   - `Copy-Item .env.example .env`
2. Start infrastructure and services:
   - `docker compose up --build`
3. API base:
   - `http://localhost:8000`
4. Metrics:
   - `http://localhost:8000/metrics`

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

## Notes

- Hyperledger Fabric sink is pluggable but deferred in MVP.
- LSTM/GNN adapters are contract-complete and mocked by default.
