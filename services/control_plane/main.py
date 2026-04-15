from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException, Query, Response
from fastapi.responses import ORJSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from sqlalchemy import select
from sqlalchemy.orm import Session

from shared.contracts.adbis_contracts import (
    Alert,
    EventEnvelope,
    IncidentLabel,
    RetrainRequest,
    TelemetryEvent,
    Topics,
)
from shared.lib.adbis_shared.database import Base, SessionLocal, engine, get_db_session
from shared.lib.adbis_shared.es_client import get_es_client
from shared.lib.adbis_shared.jsonutil import dumps, loads
from shared.lib.adbis_shared.kafka_bus import EventConsumer, EventPublisher
from shared.lib.adbis_shared.logging import setup_logging
from shared.lib.adbis_shared.models import (
    AlertRecord,
    AuditChainRecord,
    IncidentLabelRecord,
    ModelMetadata,
    ModelPromotion,
    Policy,
)
from shared.lib.adbis_shared.observability import setup_tracing
from shared.lib.adbis_shared.rate_limit import InMemoryRateLimiter, rate_limit_dependency
from shared.lib.adbis_shared.redis_client import get_redis_client
from shared.lib.adbis_shared.security import require_roles
from shared.lib.adbis_shared.settings import get_settings

from services.control_plane.schemas import (
    IncidentLabelRequest,
    PolicyCreateRequest,
    PolicyUpdateRequest,
    RetrainRequestBody,
    TelemetryBatchRequest,
)
from services.ingestion.service import IngestionService


settings = get_settings()
setup_logging(settings.log_level)
setup_tracing("control-plane")

app = FastAPI(title="ADBIS Control Plane", version="0.1.0", default_response_class=ORJSONResponse)

INGEST_COUNTER = Counter("adbis_ingest_events_total", "Telemetry events ingested")
INGEST_LATENCY = Histogram("adbis_ingest_latency_seconds", "Telemetry ingest latency")

publisher = EventPublisher(settings)
ingestion_service = IngestionService(publisher)
rate_limiter = InMemoryRateLimiter(settings.rate_limit_per_minute)
es_client = get_es_client()

_bg_tasks: list[asyncio.Task] = []
_bg_consumers: list[EventConsumer] = []


async def _persist_generated_alerts() -> None:
    consumer = EventConsumer(
        settings,
        Topics.ALERTS_GENERATED,
        f"{settings.kafka_group_prefix}-control-alerts",
    )
    _bg_consumers.append(consumer)
    await consumer.start()
    try:
        async for message in consumer.messages():
            alert = Alert.model_validate(message["payload"])
            with SessionLocal() as db:
                existing = db.get(AlertRecord, alert.alert_id)
                if existing:
                    existing.payload_json = dumps(alert.model_dump(mode="json"))
                    existing.risk_score = alert.risk_score
                    existing.severity = alert.severity
                else:
                    db.add(
                        AlertRecord(
                            id=alert.alert_id,
                            entity_id=alert.entity_id,
                            risk_score=alert.risk_score,
                            severity=alert.severity,
                            correlation_id=message["correlation_id"],
                            payload_json=dumps(alert.model_dump(mode="json")),
                        )
                    )
                db.commit()
            es_client.index(
                index="adbis-alerts",
                id=alert.alert_id,
                document={
                    "alert": alert.model_dump(mode="json"),
                    "correlation_id": message["correlation_id"],
                },
            )
    finally:
        await consumer.stop()


async def _persist_model_promotions() -> None:
    consumer = EventConsumer(
        settings,
        Topics.MODEL_PROMOTIONS,
        f"{settings.kafka_group_prefix}-control-models",
    )
    _bg_consumers.append(consumer)
    await consumer.start()
    try:
        async for message in consumer.messages():
            payload = message["payload"]
            with SessionLocal() as db:
                db.add(
                    ModelPromotion(
                        model_name=payload["model_name"],
                        candidate_version=payload["candidate_version"],
                        production_version=payload.get("production_version"),
                        promoted=bool(payload["promoted"]),
                        metrics_json=dumps(payload.get("metrics", {})),
                    )
                )
                db.commit()
    finally:
        await consumer.stop()


@app.on_event("startup")
async def startup() -> None:
    Base.metadata.create_all(bind=engine)
    await publisher.start()
    _bg_tasks.extend(
        [
            asyncio.create_task(_persist_generated_alerts()),
            asyncio.create_task(_persist_model_promotions()),
        ]
    )


@app.on_event("shutdown")
async def shutdown() -> None:
    for task in _bg_tasks:
        task.cancel()
    for consumer in _bg_consumers:
        await consumer.stop()
    await publisher.stop()


@app.get("/metrics")
async def metrics():
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@app.post("/telemetry/ingest")
async def ingest_telemetry(
    event: TelemetryEvent,
    _: None = Depends(rate_limit_dependency(rate_limiter)),
) -> dict:
    with INGEST_LATENCY.time():
        result = await ingestion_service.ingest_one(event)
    INGEST_COUNTER.inc()
    return {"status": "accepted", **result}


@app.post("/telemetry/batch")
async def ingest_batch(
    request: TelemetryBatchRequest,
    _: None = Depends(rate_limit_dependency(rate_limiter)),
) -> dict:
    with INGEST_LATENCY.time():
        results = await ingestion_service.ingest_batch(request.events)
    INGEST_COUNTER.inc(len(results))
    return {"status": "accepted", "count": len(results), "results": results}


@app.get("/alerts")
async def list_alerts(
    severity: str | None = Query(default=None),
    entity_id: str | None = Query(default=None),
    limit: int = Query(default=50, le=200),
    offset: int = Query(default=0, ge=0),
    _: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db_session),
) -> dict:
    query = select(AlertRecord).order_by(AlertRecord.created_at.desc()).offset(offset).limit(limit)
    if severity:
        query = query.where(AlertRecord.severity == severity)
    if entity_id:
        query = query.where(AlertRecord.entity_id == entity_id)
    rows = db.execute(query).scalars().all()
    return {"items": [loads(row.payload_json) for row in rows], "count": len(rows)}


@app.get("/alerts/{alert_id}")
async def get_alert(
    alert_id: str,
    _: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db_session),
) -> dict:
    row = db.get(AlertRecord, alert_id)
    if not row:
        raise HTTPException(status_code=404, detail="alert not found")
    return {"alert": loads(row.payload_json), "correlation_id": row.correlation_id}


@app.post("/alerts/{alert_id}/label")
async def label_alert(
    alert_id: str,
    request: IncidentLabelRequest,
    claims: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db_session),
) -> dict:
    row = db.get(AlertRecord, alert_id)
    if not row:
        raise HTTPException(status_code=404, detail="alert not found")

    label: IncidentLabel = request.label
    db.add(
        IncidentLabelRecord(
            alert_id=alert_id,
            label=label.label,
            notes=label.notes,
            labeled_by=claims.get("preferred_username", label.labeled_by),
        )
    )
    db.commit()

    envelope = EventEnvelope(
        event_type="incident.labels",
        entity_id=row.entity_id,
        correlation_id=row.correlation_id,
        payload=label.model_dump(mode="json"),
    )
    await publisher.publish(Topics.INCIDENT_LABELS, envelope)

    return {"status": "recorded"}


@app.post("/policies")
async def create_policy(
    request: PolicyCreateRequest,
    _: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db_session),
) -> dict:
    policy = Policy(
        name=request.name,
        high_auto_response=request.high_auto_response,
        critical_auto_response=request.critical_auto_response,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return {
        "id": policy.id,
        "name": policy.name,
        "high_auto_response": policy.high_auto_response,
        "critical_auto_response": policy.critical_auto_response,
    }


@app.get("/policies")
async def list_policies(
    _: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db_session),
) -> dict:
    rows = db.execute(select(Policy).order_by(Policy.created_at.desc())).scalars().all()
    return {
        "items": [
            {
                "id": row.id,
                "name": row.name,
                "high_auto_response": row.high_auto_response,
                "critical_auto_response": row.critical_auto_response,
            }
            for row in rows
        ]
    }


@app.put("/policies/{policy_id}")
async def update_policy(
    policy_id: str,
    request: PolicyUpdateRequest,
    _: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db_session),
) -> dict:
    row = db.get(Policy, policy_id)
    if not row:
        raise HTTPException(status_code=404, detail="policy not found")
    if request.high_auto_response is not None:
        row.high_auto_response = request.high_auto_response
    if request.critical_auto_response is not None:
        row.critical_auto_response = request.critical_auto_response
    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "high_auto_response": row.high_auto_response,
        "critical_auto_response": row.critical_auto_response,
    }


@app.get("/profiles/{entity_id}")
async def get_profile(
    entity_id: str,
    _: dict = Depends(require_roles("admin", "analyst")),
) -> dict:
    redis = get_redis_client()
    raw = await redis.get(f"profile:{entity_id}")
    if raw:
        return {"source": "redis", "profile": loads(raw)}

    result = es_client.get(index="adbis-profiles", id=entity_id, ignore=[404])
    if result and result.get("found"):
        return {"source": "elasticsearch", "profile": result["_source"]}
    raise HTTPException(status_code=404, detail="profile not found")


@app.get("/audit/{event_id}")
async def get_audit(
    event_id: str,
    _: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db_session),
) -> dict:
    row = db.get(AuditChainRecord, event_id)
    if not row:
        row = db.execute(
            select(AuditChainRecord).where(AuditChainRecord.record_hash == event_id)
        ).scalars().first()
    if not row:
        raise HTTPException(status_code=404, detail="audit event not found")
    return {
        "id": row.id,
        "event_type": row.event_type,
        "correlation_id": row.correlation_id,
        "payload": loads(row.payload_json),
        "prev_hash": row.prev_hash,
        "record_hash": row.record_hash,
    }


@app.post("/model/retrain")
async def model_retrain(
    request: RetrainRequestBody,
    claims: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db_session),
) -> dict:
    retrain = RetrainRequest(
        triggered_by=claims.get("preferred_username", "system"),
        reason=request.reason,
    )
    envelope = EventEnvelope(
        event_type="model.retrain.requests",
        entity_id=retrain.triggered_by,
        payload=retrain.model_dump(mode="json"),
    )
    await publisher.publish(Topics.MODEL_RETRAIN_REQUESTS, envelope)

    db.add(
        ModelMetadata(
            model_name="rtade-hybrid",
            version=f"candidate-{int(datetime.now(timezone.utc).timestamp())}",
            status="queued",
        )
    )
    db.commit()

    return {"status": "queued", "request_id": retrain.request_id}


@app.get("/model/status")
async def model_status(
    _: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db_session),
) -> dict:
    metadata = db.execute(select(ModelMetadata).order_by(ModelMetadata.created_at.desc())).scalars().all()
    promotions = db.execute(select(ModelPromotion).order_by(ModelPromotion.created_at.desc())).scalars().all()

    return {
        "models": [
            {
                "model_name": row.model_name,
                "version": row.version,
                "status": row.status,
                "metric_auc": row.metric_auc,
            }
            for row in metadata
        ],
        "promotions": [
            {
                "model_name": row.model_name,
                "candidate_version": row.candidate_version,
                "production_version": row.production_version,
                "promoted": row.promoted,
                "metrics": loads(row.metrics_json),
            }
            for row in promotions
        ],
    }


@app.get("/replay/{incident_id}")
async def replay_incident(
    incident_id: str,
    _: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db_session),
) -> dict:
    correlation_id = incident_id
    alert = db.get(AlertRecord, incident_id)
    if alert:
        correlation_id = alert.correlation_id

    rows = db.execute(
        select(AuditChainRecord)
        .where(AuditChainRecord.correlation_id == correlation_id)
        .order_by(AuditChainRecord.created_at.asc())
    ).scalars().all()

    if not rows:
        raise HTTPException(status_code=404, detail="incident replay not found")

    return {
        "incident_id": incident_id,
        "correlation_id": correlation_id,
        "timeline": [
            {
                "event_type": row.event_type,
                "payload": loads(row.payload_json),
                "record_hash": row.record_hash,
                "created_at": row.created_at.isoformat(),
            }
            for row in rows
        ],
    }
