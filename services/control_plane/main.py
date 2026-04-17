from __future__ import annotations

import asyncio
from collections import Counter as CollectionCounter
from datetime import datetime, timedelta, timezone
import hashlib
import logging
import os
from pathlib import Path
import secrets
from typing import Any
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Query, Response
from fastapi.responses import HTMLResponse, ORJSONResponse
import httpx
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from shared.contracts.adbis_contracts import (
    Alert,
    AuditRecord,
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
    DataMigrationJob,
    HoneypotEngagement,
    HoneypotLure,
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
    DataExportRequest,
    DataImportRequest,
    DemoAttackRequest,
    DemoRealtimeRequest,
    HoneypotLureCreateRequest,
    IncidentLabelRequest,
    MigrationStatusResponse,
    PolicyCreateRequest,
    PolicyUpdateRequest,
    RetrainRequestBody,
    TelemetryBatchRequest,
    TwoFactorChallengeRequest,
    TwoFactorChallengeStatusResponse,
    TwoFactorVerifyRequest,
)
from services.ingestion.service import IngestionService


settings = get_settings()
setup_logging(settings.log_level)
setup_tracing("control-plane")

app = FastAPI(title="ADBIS Control Plane", version="0.1.0", default_response_class=ORJSONResponse)
LOGGER = logging.getLogger(__name__)

INGEST_COUNTER = Counter("adbis_ingest_events_total", "Telemetry events ingested")
INGEST_LATENCY = Histogram("adbis_ingest_latency_seconds", "Telemetry ingest latency")

publisher = EventPublisher(settings)
ingestion_service = IngestionService(publisher)
rate_limiter = InMemoryRateLimiter(settings.rate_limit_per_minute)
es_client = get_es_client()
redis_client = get_redis_client()

_bg_tasks: list[asyncio.Task] = []
_bg_consumers: list[EventConsumer] = []
_smoke_ui_path = Path(__file__).with_name("smoke_ui.html")

_DEMO_ENABLED_ENVS = {"dev", "local", "test"}
_TWO_FACTOR_PREFIX = "auth:2fa:challenge:"
_TWO_FACTOR_MAX_ATTEMPTS = 5


def _ensure_demo_enabled() -> None:
    if settings.app_env not in _DEMO_ENABLED_ENVS:
        raise HTTPException(status_code=403, detail="demo endpoint disabled")


def _two_factor_key(challenge_id: str) -> str:
    return f"{_TWO_FACTOR_PREFIX}{challenge_id}"


def _hash_otp(otp_code: str) -> str:
    return hashlib.sha256(otp_code.encode("utf-8")).hexdigest()


def _remaining_ttl_seconds(payload: dict[str, Any]) -> int:
    raw_expires = payload.get("expires_at")
    if not raw_expires:
        return 60
    expires_at = datetime.fromisoformat(str(raw_expires))
    remaining = int((expires_at - datetime.now(timezone.utc)).total_seconds())
    return max(1, remaining)


async def _load_two_factor_challenge(challenge_id: str) -> dict[str, Any] | None:
    raw = await redis_client.get(_two_factor_key(challenge_id))
    if not raw:
        return None
    payload = loads(raw)
    if not isinstance(payload, dict):
        return None
    return payload


async def _save_two_factor_challenge(challenge_id: str, payload: dict[str, Any], ttl_seconds: int) -> None:
    await redis_client.set(_two_factor_key(challenge_id), dumps(payload), ex=max(1, ttl_seconds))


def _two_factor_status_payload(payload: dict[str, Any], *, include_test_otp: bool = False) -> dict[str, Any]:
    status_payload = {
        "challenge_id": payload["challenge_id"],
        "entity_id": payload["entity_id"],
        "status": payload["status"],
        "reason": payload["reason"],
        "risk_score": int(payload["risk_score"]),
        "created_at": datetime.fromisoformat(str(payload["created_at"])),
        "expires_at": datetime.fromisoformat(str(payload["expires_at"])),
        "failed_attempts": int(payload.get("failed_attempts", 0)),
        "mismatch_fields": list(payload.get("mismatch_fields") or []),
    }
    if include_test_otp and settings.app_env in _DEMO_ENABLED_ENVS:
        status_payload["test_otp_code"] = payload.get("otp_code")
    return status_payload


def _build_pipeline_summary(db: Session, correlation_id: str) -> dict:
    alert_rows = db.execute(
        select(AlertRecord)
        .where(AlertRecord.correlation_id == correlation_id)
        .order_by(AlertRecord.created_at.desc())
        .limit(50)
    ).scalars().all()

    audit_rows = db.execute(
        select(AuditChainRecord)
        .where(AuditChainRecord.correlation_id == correlation_id)
        .order_by(AuditChainRecord.created_at.asc())
        .limit(200)
    ).scalars().all()

    alerts = [loads(row.payload_json) for row in alert_rows]
    enrichments: list[dict] = []
    responses: list[dict] = []
    audit: list[dict] = []
    for row in audit_rows:
        payload = loads(row.payload_json)
        if row.event_type == "alerts.enriched":
            enrichments.append(payload)
        elif row.event_type == "response.actions":
            responses.append(payload)
        audit.append(
            {
                "event_type": row.event_type,
                "payload": payload,
                "prev_hash": row.prev_hash,
                "record_hash": row.record_hash,
                "created_at": row.created_at.isoformat(),
            }
        )

    return {
        "correlation_id": correlation_id,
        "counts": {
            "alerts": len(alerts),
            "enrichments": len(enrichments),
            "responses": len(responses),
            "audit_records": len(audit),
        },
        "alerts_by_severity": dict(
            CollectionCounter(alert.get("severity", "UNKNOWN") for alert in alerts)
        ),
        "response_statuses": dict(
            CollectionCounter(action.get("status", "unknown") for action in responses)
        ),
        "alerts": alerts,
        "enrichments": enrichments,
        "responses": responses,
        "audit": audit,
    }


def _github_sensitivity(event_type: str) -> str:
    if event_type in {"RepositoryVulnerabilityAlertEvent", "DeleteEvent", "MemberEvent"}:
        return "high"
    if event_type in {"PushEvent", "PullRequestEvent", "IssuesEvent"}:
        return "medium"
    return "low"


def _map_github_event_to_telemetry(item: dict) -> TelemetryEvent:
    actor = item.get("actor") or {}
    repo = item.get("repo") or {}
    payload = item.get("payload") or {}

    access_count = int(payload.get("size") or payload.get("distinct_size") or 1)
    return TelemetryEvent(
        source="github-public-events",
        user_id=actor.get("login") or "unknown",
        ip="github-public-api",
        user_agent="github-events-v3",
        event_type=item.get("type") or "unknown",
        resource=repo.get("name") or "unknown/repo",
        sensitivity=_github_sensitivity(item.get("type") or "unknown"),
        access_count=max(access_count, 1),
        timestamp=item.get("created_at") or datetime.now(timezone.utc).isoformat(),
        geo="global",
        device_fingerprint=str(actor.get("id") or "unknown"),
    )


def _ensure_attack_lab_policy(db: Session) -> Policy:
    policy_name = "attack-lab-autopolicy"
    policy = db.execute(select(Policy).where(Policy.name == policy_name)).scalars().first()
    if not policy:
        policy = Policy(
            name=policy_name,
            high_auto_response=True,
            critical_auto_response=True,
            exfiltration_block_enabled=True,
            honeypot_engagement_enabled=True,
            redact_export_payloads=True,
        )
        db.add(policy)
    else:
        policy.high_auto_response = True
        policy.critical_auto_response = True
        policy.exfiltration_block_enabled = True
        policy.honeypot_engagement_enabled = True
    db.commit()
    db.refresh(policy)
    return policy


def _build_attack_events(request: DemoAttackRequest) -> list[TelemetryEvent]:
    now_iso = datetime.now(timezone.utc).isoformat()

    scenario_templates: dict[str, list[dict[str, Any]]] = {
        "lotl_powershell": [
            {
                "event_type": "powershell_encoded_command",
                "resource": "powershell.exe -enc <base64>",
                "ip": "10.0.4.22",
                "geo": "Unknown VPN Exit",
                "access_count": 1800,
            },
            {
                "event_type": "wmic_remote_exec",
                "resource": "wmic process call create cmd.exe",
                "ip": "10.0.4.23",
                "geo": "Unknown VPN Exit",
                "access_count": 1650,
            },
            {
                "event_type": "rundll32_execution",
                "resource": "rundll32.exe javascript:..",
                "ip": "10.0.4.24",
                "geo": "Unknown VPN Exit",
                "access_count": 1700,
            },
        ],
        "ssrf_metadata_exfil": [
            {
                "event_type": "metadata_probe",
                "resource": "http://169.254.169.254/latest/meta-data/iam/security-credentials",
                "ip": "169.254.169.254",
                "geo": "cloud-internal",
                "access_count": 1200,
            },
            {
                "event_type": "token_exfil_attempt",
                "resource": "POST /exfil/cloud-keys",
                "ip": "34.199.82.10",
                "geo": "Unknown VPN Exit",
                "access_count": 1400,
            },
        ],
        "data_exfiltration_burst": [
            {
                "event_type": "file_read",
                "resource": "finance/payroll_2026_master.xlsx",
                "ip": "185.72.100.45",
                "geo": "Moscow, RU",
                "access_count": 2500,
            },
            {
                "event_type": "bulk_download",
                "resource": "s3://corp-sensitive/hr-archive/*",
                "ip": "185.72.100.45",
                "geo": "Moscow, RU",
                "access_count": 2800,
            },
        ],
        "credential_stuffing": [
            {
                "event_type": "login_failed",
                "resource": "auth/login",
                "ip": "91.240.118.77",
                "geo": "Unknown VPN Exit",
                "access_count": 2200,
            },
            {
                "event_type": "mfa_bypass_attempt",
                "resource": "auth/mfa/challenge",
                "ip": "91.240.118.77",
                "geo": "Unknown VPN Exit",
                "access_count": 1800,
            },
        ],
    }

    templates = scenario_templates[request.scenario]
    events: list[TelemetryEvent] = []
    for idx in range(request.max_events):
        base = templates[idx % len(templates)]
        events.append(
            TelemetryEvent(
                source=f"attack-lab:{request.scenario}",
                user_id=request.entity_id,
                ip=base["ip"],
                user_agent="attack-lab-simulator/1.0",
                event_type=base["event_type"],
                resource=base["resource"],
                sensitivity="high",
                access_count=int(base["access_count"]),
                timestamp=now_iso,
                geo=base["geo"],
                device_fingerprint=f"attack-lab-{request.entity_id}",
                lateral_movement_flag=True,
            )
        )
    return events


async def _fetch_realtime_github_events(max_events: int) -> list[TelemetryEvent]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "adbis-realtime-demo",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    github_token = os.getenv("GITHUB_TOKEN")
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"

    async with httpx.AsyncClient(timeout=20) as client:
        response = await client.get(
            "https://api.github.com/events",
            params={"per_page": max_events},
            headers=headers,
        )
        response.raise_for_status()
        payload = response.json()

    if not isinstance(payload, list):
        return []
    return [_map_github_event_to_telemetry(item) for item in payload[:max_events] if isinstance(item, dict)]


async def _fetch_demo_admin_token() -> dict[str, Any]:
    token_url = f"{settings.keycloak_base_url}/realms/{settings.keycloak_realm}/protocol/openid-connect/token"
    form_data = {
        "grant_type": "password",
        "client_id": settings.keycloak_admin_client_id,
        "username": settings.keycloak_admin_username,
        "password": settings.keycloak_admin_password,
    }

    async with httpx.AsyncClient(timeout=20) as client:
        response = await client.post(token_url, data=form_data)

    try:
        payload = response.json()
    except Exception:  # noqa: BLE001
        payload = {"detail": response.text}

    if response.status_code >= 400:
        detail = payload.get("error_description") or payload.get("error") or payload.get("detail")
        raise HTTPException(status_code=502, detail=f"keycloak token request failed: {detail}")

    access_token = payload.get("access_token")
    if not access_token:
        raise HTTPException(status_code=502, detail="keycloak response missing access_token")

    return payload


_SENSITIVE_KEYS = {
    "ip",
    "user_id",
    "email",
    "token",
    "device_fingerprint",
    "ciphertext_b64",
    "nonce_b64",
}


def _redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, nested in value.items():
            if key.lower() in _SENSITIVE_KEYS:
                out[key] = "***redacted***"
            else:
                out[key] = _redact_value(nested)
        return out
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    return value


def _apply_field_mapping(record: dict[str, Any], mapping: dict[str, str] | None) -> dict[str, Any]:
    if not mapping:
        return record
    out = dict(record)
    for old_key, new_key in mapping.items():
        if old_key in out and new_key not in out:
            out[new_key] = out.pop(old_key)
    return out


def _migration_status_response(job: DataMigrationJob) -> MigrationStatusResponse:
    return MigrationStatusResponse(
        migration_id=job.id,
        entity_type=job.entity_type,
        operation=job.operation,
        status=job.status,
        records_total=job.records_total,
        records_processed=job.records_processed,
        records_failed=job.records_failed,
        error_log=job.error_log,
        started_at=job.started_at,
        completed_at=job.completed_at,
    )


def _validate_import_record(entity_type: str, payload: dict[str, Any]) -> None:
    if entity_type == "alerts":
        Alert.model_validate(payload)
        return
    if entity_type == "audit_records":
        AuditRecord.model_validate(payload)
        return
    if entity_type == "incident_labels":
        IncidentLabel.model_validate(payload)
        return
    raise ValueError(f"unsupported entity type: {entity_type}")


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
            trace_id = message.get("trace_id", "")
            try:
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
            except Exception as exc:  # noqa: BLE001
                LOGGER.exception("control-plane alert persistence failed")
                try:
                    await publisher.publish_dlq(
                        consumer.topic,
                        message,
                        str(exc),
                        trace_id=trace_id,
                    )
                except Exception:  # noqa: BLE001
                    LOGGER.exception("control-plane failed to publish alert dlq event")
            finally:
                if not consumer.auto_commit:
                    await consumer.commit()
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
            trace_id = message.get("trace_id", "")
            try:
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
            except Exception as exc:  # noqa: BLE001
                LOGGER.exception("control-plane model promotion persistence failed")
                try:
                    await publisher.publish_dlq(
                        consumer.topic,
                        message,
                        str(exc),
                        trace_id=trace_id,
                    )
                except Exception:  # noqa: BLE001
                    LOGGER.exception("control-plane failed to publish model dlq event")
            finally:
                if not consumer.auto_commit:
                    await consumer.commit()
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


@app.get("/smoke-ui", response_class=HTMLResponse)
async def smoke_ui() -> HTMLResponse:
    return HTMLResponse(content=_smoke_ui_path.read_text(encoding="utf-8"))


@app.post("/demo/admin/token")
async def demo_admin_token() -> dict:
    _ensure_demo_enabled()
    try:
        payload = await _fetch_demo_admin_token()
        return {
            "token_type": payload.get("token_type", "Bearer"),
            "access_token": payload.get("access_token"),
            "expires_in": payload.get("expires_in"),
            "realm": settings.keycloak_realm,
            "client_id": settings.keycloak_admin_client_id,
            "source": "keycloak",
        }
    except HTTPException:
        # Dev fallback when Keycloak realm/client is unavailable.
        return {
            "token_type": "Bearer",
            "access_token": settings.demo_admin_token,
            "expires_in": 86400,
            "realm": settings.keycloak_realm,
            "client_id": settings.keycloak_admin_client_id,
            "source": "local-dev-fallback",
        }


@app.post("/auth/2fa/challenge", response_model=TwoFactorChallengeStatusResponse)
async def create_two_factor_challenge(
    request: TwoFactorChallengeRequest,
    _: dict = Depends(require_roles("admin", "analyst")),
    __: None = Depends(rate_limit_dependency(rate_limiter)),
) -> dict:
    challenge_id = str(uuid4())
    otp_code = f"{secrets.randbelow(1000000):06d}"
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=request.expires_in_seconds)

    payload = {
        "challenge_id": challenge_id,
        "entity_id": request.entity_id,
        "status": "pending",
        "reason": request.reason,
        "risk_score": request.risk_score,
        "expected_cookie_hash": request.cookie_hash,
        "expected_device_fingerprint": request.device_fingerprint,
        "expected_browser_dna": request.browser_dna,
        "failed_attempts": 0,
        "mismatch_fields": [],
        "created_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
        "otp_hash": _hash_otp(otp_code),
        "otp_code": otp_code,
    }

    await _save_two_factor_challenge(challenge_id, payload, request.expires_in_seconds)
    await publisher.publish(
        Topics.AUDIT_EVENTS,
        EventEnvelope(
            event_type="auth.2fa.challenge",
            entity_id=request.entity_id,
            correlation_id=challenge_id,
            payload={
                "challenge_id": challenge_id,
                "reason": request.reason,
                "risk_score": request.risk_score,
                "expires_at": expires_at.isoformat(),
            },
        ),
    )
    return _two_factor_status_payload(payload, include_test_otp=True)


@app.get("/auth/2fa/challenge/{challenge_id}", response_model=TwoFactorChallengeStatusResponse)
async def get_two_factor_challenge(
    challenge_id: str,
    _: dict = Depends(require_roles("admin", "analyst")),
) -> dict:
    payload = await _load_two_factor_challenge(challenge_id)
    if not payload:
        raise HTTPException(status_code=404, detail="2fa challenge not found")
    return _two_factor_status_payload(payload, include_test_otp=settings.app_env in _DEMO_ENABLED_ENVS)


@app.post("/auth/2fa/verify")
async def verify_two_factor_challenge(
    request: TwoFactorVerifyRequest,
    _: None = Depends(rate_limit_dependency(rate_limiter)),
) -> dict:
    payload = await _load_two_factor_challenge(request.challenge_id)
    if not payload:
        raise HTTPException(status_code=404, detail="2fa challenge not found")

    now = datetime.now(timezone.utc)
    expires_at = datetime.fromisoformat(str(payload["expires_at"]))
    if now >= expires_at:
        payload["status"] = "expired"
        await _save_two_factor_challenge(request.challenge_id, payload, 60)
        return {
            "status": "expired",
            "challenge_id": request.challenge_id,
            "entity_id": payload["entity_id"],
            "verified": False,
            "detail": "challenge expired",
        }

    if payload.get("status") in {"verified", "locked"}:
        return {
            "status": payload["status"],
            "challenge_id": request.challenge_id,
            "entity_id": payload["entity_id"],
            "verified": payload.get("status") == "verified",
            "detail": "challenge already finalized",
        }

    mismatch_fields: list[str] = []
    expected_pairs = [
        ("cookie_hash", "expected_cookie_hash"),
        ("device_fingerprint", "expected_device_fingerprint"),
        ("browser_dna", "expected_browser_dna"),
    ]
    for request_key, expected_key in expected_pairs:
        expected_value = payload.get(expected_key)
        request_value = getattr(request, request_key)
        if expected_value and request_value and str(expected_value) != str(request_value):
            mismatch_fields.append(request_key)

    failed_attempts = int(payload.get("failed_attempts", 0))
    otp_match = payload.get("otp_hash") == _hash_otp(request.otp_code)

    if mismatch_fields or not otp_match:
        failed_attempts += 1
        payload["failed_attempts"] = failed_attempts
        payload["mismatch_fields"] = mismatch_fields
        payload["status"] = "locked" if failed_attempts >= _TWO_FACTOR_MAX_ATTEMPTS else "failed"
        await _save_two_factor_challenge(request.challenge_id, payload, _remaining_ttl_seconds(payload))

        await publisher.publish(
            Topics.AUDIT_EVENTS,
            EventEnvelope(
                event_type="auth.2fa.failed",
                entity_id=payload["entity_id"],
                correlation_id=request.challenge_id,
                payload={
                    "challenge_id": request.challenge_id,
                    "failed_attempts": failed_attempts,
                    "mismatch_fields": mismatch_fields,
                    "status": payload["status"],
                },
            ),
        )
        return {
            "status": payload["status"],
            "challenge_id": request.challenge_id,
            "entity_id": payload["entity_id"],
            "verified": False,
            "failed_attempts": failed_attempts,
            "mismatch_fields": mismatch_fields,
            "detail": "invalid otp or fingerprint mismatch",
        }

    payload["status"] = "verified"
    payload["verified_at"] = now.isoformat()
    payload["mismatch_fields"] = []
    await _save_two_factor_challenge(request.challenge_id, payload, _remaining_ttl_seconds(payload))

    await publisher.publish(
        Topics.AUDIT_EVENTS,
        EventEnvelope(
            event_type="auth.2fa.verified",
            entity_id=payload["entity_id"],
            correlation_id=request.challenge_id,
            payload={
                "challenge_id": request.challenge_id,
                "verified_at": payload["verified_at"],
            },
        ),
    )
    return {
        "status": "verified",
        "challenge_id": request.challenge_id,
        "entity_id": payload["entity_id"],
        "verified": True,
        "detail": "2fa challenge verified",
    }


@app.post("/telemetry/ingest")
async def ingest_telemetry(
    event: TelemetryEvent,
    correlation_id: str | None = Query(default=None),
    _: None = Depends(rate_limit_dependency(rate_limiter)),
) -> dict:
    with INGEST_LATENCY.time():
        result = await ingestion_service.ingest_one(event, correlation_id=correlation_id)
    INGEST_COUNTER.inc()
    return {"status": "accepted", **result}


@app.post("/telemetry/batch")
async def ingest_batch(
    request: TelemetryBatchRequest,
    correlation_id: str | None = Query(default=None),
    _: None = Depends(rate_limit_dependency(rate_limiter)),
) -> dict:
    with INGEST_LATENCY.time():
        results = await ingestion_service.ingest_batch(request.events, correlation_id=correlation_id)
    INGEST_COUNTER.inc(len(results))
    return {"status": "accepted", "count": len(results), "results": results}


@app.get("/smoke/pipeline/{correlation_id}")
async def smoke_pipeline_report(
    correlation_id: str,
    db: Session = Depends(get_db_session),
) -> dict:
    _ensure_demo_enabled()
    return _build_pipeline_summary(db, correlation_id)


@app.post("/demo/realtime/run")
async def run_realtime_demo(
    request: DemoRealtimeRequest,
    db: Session = Depends(get_db_session),
) -> dict:
    _ensure_demo_enabled()

    if request.source != "github_events":
        raise HTTPException(status_code=400, detail="unsupported source")

    try:
        events = await _fetch_realtime_github_events(request.max_events)
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"failed to fetch real-time source: {exc}") from exc

    if not events:
        raise HTTPException(status_code=502, detail="source returned no events")

    correlation_id = str(uuid4())
    with INGEST_LATENCY.time():
        results = await ingestion_service.ingest_batch(events, correlation_id=correlation_id)
    INGEST_COUNTER.inc(len(results))

    # Give workers a brief moment to process newly published telemetry.
    await asyncio.sleep(2.0)
    summary = _build_pipeline_summary(db, correlation_id)
    return {
        "status": "accepted",
        "source": request.source,
        "events_ingested": len(results),
        "correlation_id": correlation_id,
        "summary": summary,
    }


@app.post("/demo/attack/run")
async def run_attack_demo(
    request: DemoAttackRequest,
    db: Session = Depends(get_db_session),
) -> dict:
    _ensure_demo_enabled()

    if request.auto_response_policy:
        _ensure_attack_lab_policy(db)

    events = _build_attack_events(request)
    correlation_id = str(uuid4())

    with INGEST_LATENCY.time():
        results = await ingestion_service.ingest_batch(events, correlation_id=correlation_id)
    INGEST_COUNTER.inc(len(results))

    await asyncio.sleep(request.watch_seconds)
    summary = _build_pipeline_summary(db, correlation_id)

    return {
        "status": "accepted",
        "mode": "attack-lab",
        "scenario": request.scenario,
        "entity_id": request.entity_id,
        "events_ingested": len(results),
        "correlation_id": correlation_id,
        "summary": summary,
    }


@app.get("/demo/correlation/{correlation_id}")
async def demo_correlation_summary(
    correlation_id: str,
    db: Session = Depends(get_db_session),
) -> dict:
    _ensure_demo_enabled()
    return _build_pipeline_summary(db, correlation_id)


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

    related = db.execute(
        select(AuditChainRecord)
        .where(AuditChainRecord.correlation_id == row.correlation_id)
        .order_by(AuditChainRecord.created_at.asc())
    ).scalars().all()

    enrichments: list[dict] = []
    responses: list[dict] = []
    for audit in related:
        payload = loads(audit.payload_json)
        if audit.event_type == "alerts.enriched":
            alert_payload = payload.get("alert", {}) if isinstance(payload, dict) else {}
            if alert_payload.get("alert_id") == alert_id:
                enrichments.append(payload)
        if (
            audit.event_type == "response.actions"
            and isinstance(payload, dict)
            and payload.get("alert_id") == alert_id
        ):
            responses.append(payload)

    return {
        "alert": loads(row.payload_json),
        "correlation_id": row.correlation_id,
        "enrichments": enrichments,
        "responses": responses,
    }


@app.get("/alerts/{alert_id}/responses")
async def get_alert_responses(
    alert_id: str,
    _: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db_session),
) -> dict:
    row = db.get(AlertRecord, alert_id)
    if not row:
        raise HTTPException(status_code=404, detail="alert not found")

    related = db.execute(
        select(AuditChainRecord)
        .where(AuditChainRecord.correlation_id == row.correlation_id)
        .order_by(AuditChainRecord.created_at.asc())
    ).scalars().all()

    responses = []
    for audit in related:
        if audit.event_type != "response.actions":
            continue
        payload = loads(audit.payload_json)
        if payload.get("alert_id") == alert_id:
            responses.append(payload)

    return {"alert_id": alert_id, "correlation_id": row.correlation_id, "actions": responses}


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
    existing = db.execute(select(Policy).where(Policy.name == request.name)).scalars().first()
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"policy with name '{request.name}' already exists",
        )

    policy = Policy(
        name=request.name,
        high_auto_response=request.high_auto_response,
        critical_auto_response=request.critical_auto_response,
        exfiltration_block_enabled=request.exfiltration_block_enabled,
        honeypot_engagement_enabled=request.honeypot_engagement_enabled,
        redact_export_payloads=request.redact_export_payloads,
    )
    db.add(policy)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        # Race-safe fallback for duplicate inserts on unique policy name.
        if "policies_name_key" in str(exc.orig):
            raise HTTPException(
                status_code=409,
                detail=f"policy with name '{request.name}' already exists",
            ) from exc
        raise
    db.refresh(policy)
    return {
        "id": policy.id,
        "name": policy.name,
        "high_auto_response": policy.high_auto_response,
        "critical_auto_response": policy.critical_auto_response,
        "exfiltration_block_enabled": policy.exfiltration_block_enabled,
        "honeypot_engagement_enabled": policy.honeypot_engagement_enabled,
        "redact_export_payloads": policy.redact_export_payloads,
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
                "exfiltration_block_enabled": row.exfiltration_block_enabled,
                "honeypot_engagement_enabled": row.honeypot_engagement_enabled,
                "redact_export_payloads": row.redact_export_payloads,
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
    if request.exfiltration_block_enabled is not None:
        row.exfiltration_block_enabled = request.exfiltration_block_enabled
    if request.honeypot_engagement_enabled is not None:
        row.honeypot_engagement_enabled = request.honeypot_engagement_enabled
    if request.redact_export_payloads is not None:
        row.redact_export_payloads = request.redact_export_payloads
    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "high_auto_response": row.high_auto_response,
        "critical_auto_response": row.critical_auto_response,
        "exfiltration_block_enabled": row.exfiltration_block_enabled,
        "honeypot_engagement_enabled": row.honeypot_engagement_enabled,
        "redact_export_payloads": row.redact_export_payloads,
    }


@app.post("/honeypots")
async def create_honeypot_lure(
    request: HoneypotLureCreateRequest,
    claims: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db_session),
) -> dict:
    existing = db.execute(
        select(HoneypotLure).where(HoneypotLure.resource_name == request.resource_name)
    ).scalars().first()
    if existing:
        raise HTTPException(status_code=409, detail="honeypot resource already exists")

    lure = HoneypotLure(
        lure_type=request.lure_type,
        resource_name=request.resource_name,
        trigger_conditions_json=dumps({"trigger_contains": request.trigger_contains or ""}),
        enabled=request.enabled,
        created_by=claims.get("preferred_username", "admin"),
    )
    db.add(lure)
    db.commit()
    db.refresh(lure)
    return {
        "id": lure.id,
        "lure_type": lure.lure_type,
        "resource_name": lure.resource_name,
        "trigger_conditions": loads(lure.trigger_conditions_json),
        "enabled": lure.enabled,
        "created_by": lure.created_by,
    }


@app.get("/honeypots")
async def list_honeypot_lures(
    _: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db_session),
) -> dict:
    rows = db.execute(select(HoneypotLure).order_by(HoneypotLure.created_at.desc())).scalars().all()
    return {
        "items": [
            {
                "id": row.id,
                "lure_type": row.lure_type,
                "resource_name": row.resource_name,
                "trigger_conditions": loads(row.trigger_conditions_json),
                "enabled": row.enabled,
                "created_by": row.created_by,
                "created_at": row.created_at.isoformat(),
            }
            for row in rows
        ]
    }


@app.get("/honeypots/{lure_id}/engagements")
async def list_honeypot_engagements(
    lure_id: str,
    _: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db_session),
) -> dict:
    lure = db.get(HoneypotLure, lure_id)
    if not lure:
        raise HTTPException(status_code=404, detail="honeypot lure not found")

    rows = db.execute(
        select(HoneypotEngagement)
        .where(HoneypotEngagement.lure_id == lure_id)
        .order_by(HoneypotEngagement.engaged_at.desc())
    ).scalars().all()
    return {
        "lure_id": lure_id,
        "resource_name": lure.resource_name,
        "count": len(rows),
        "items": [
            {
                "id": row.id,
                "entity_id": row.entity_id,
                "correlation_id": row.correlation_id,
                "detected_access": loads(row.detected_access_json),
                "engaged_at": row.engaged_at.isoformat(),
            }
            for row in rows
        ],
    }


@app.post("/data/export")
async def export_data(
    request: DataExportRequest,
    _: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db_session),
) -> dict:
    policy = db.execute(select(Policy).order_by(Policy.created_at.desc())).scalars().first()
    redact = request.redact_sensitive
    if redact is None:
        redact = bool(policy.redact_export_payloads) if policy else True

    items: list[dict[str, Any]] = []
    if request.entity_type == "alerts":
        query = select(AlertRecord).order_by(AlertRecord.created_at.desc()).limit(request.limit)
        if request.severity:
            query = query.where(AlertRecord.severity == request.severity)
        if request.correlation_id:
            query = query.where(AlertRecord.correlation_id == request.correlation_id)
        rows = db.execute(query).scalars().all()
        for row in rows:
            payload = loads(row.payload_json)
            items.append(_redact_value(payload) if redact else payload)
    elif request.entity_type == "audit_records":
        query = select(AuditChainRecord).order_by(AuditChainRecord.created_at.desc()).limit(request.limit)
        if request.correlation_id:
            query = query.where(AuditChainRecord.correlation_id == request.correlation_id)
        rows = db.execute(query).scalars().all()
        for row in rows:
            payload = {
                "id": row.id,
                "event_type": row.event_type,
                "correlation_id": row.correlation_id,
                "payload": loads(row.payload_json),
                "prev_hash": row.prev_hash,
                "record_hash": row.record_hash,
                "created_at": row.created_at.isoformat(),
            }
            items.append(_redact_value(payload) if redact else payload)
    elif request.entity_type == "incident_labels":
        rows = db.execute(
            select(IncidentLabelRecord).order_by(IncidentLabelRecord.created_at.desc()).limit(request.limit)
        ).scalars().all()
        for row in rows:
            payload = {
                "id": row.id,
                "alert_id": row.alert_id,
                "label": row.label,
                "notes": row.notes,
                "labeled_by": row.labeled_by,
                "created_at": row.created_at.isoformat(),
            }
            items.append(_redact_value(payload) if redact else payload)
    else:
        raise HTTPException(status_code=400, detail="unsupported entity type")

    return {
        "entity_type": request.entity_type,
        "count": len(items),
        "redacted": redact,
        "items": items,
    }


@app.post("/data/import/validate")
async def validate_data_import(
    request: DataImportRequest,
    _: dict = Depends(require_roles("admin")),
) -> dict:
    valid_count = 0
    invalid_count = 0
    errors: list[str] = []

    for index, raw in enumerate(request.records):
        mapped = _apply_field_mapping(raw, request.field_mapping)
        try:
            _validate_import_record(request.entity_type, mapped)
            valid_count += 1
        except Exception as exc:  # noqa: BLE001
            invalid_count += 1
            errors.append(f"record[{index}]: {exc}")

    return {
        "entity_type": request.entity_type,
        "valid_count": valid_count,
        "invalid_count": invalid_count,
        "errors": errors,
    }


@app.post("/data/import")
async def import_data(
    request: DataImportRequest,
    claims: dict = Depends(require_roles("admin")),
    db: Session = Depends(get_db_session),
) -> MigrationStatusResponse:
    initiated_by = claims.get("preferred_username", "admin")
    job = DataMigrationJob(
        entity_type=request.entity_type,
        operation="import",
        status="in_progress",
        initiated_by=initiated_by,
        records_total=len(request.records),
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    processed = 0
    failed = 0
    failures: list[str] = []

    try:
        for index, raw in enumerate(request.records):
            mapped = _apply_field_mapping(raw, request.field_mapping)
            try:
                _validate_import_record(request.entity_type, mapped)

                if request.entity_type == "alerts":
                    alert = Alert.model_validate(mapped)
                    correlation_id = mapped.get("correlation_id") or str(uuid4())
                    existing = db.get(AlertRecord, alert.alert_id)
                    if existing:
                        existing.entity_id = alert.entity_id
                        existing.risk_score = alert.risk_score
                        existing.severity = alert.severity
                        existing.correlation_id = correlation_id
                        existing.payload_json = dumps(alert.model_dump(mode="json"))
                    else:
                        db.add(
                            AlertRecord(
                                id=alert.alert_id,
                                entity_id=alert.entity_id,
                                risk_score=alert.risk_score,
                                severity=alert.severity,
                                correlation_id=correlation_id,
                                payload_json=dumps(alert.model_dump(mode="json")),
                            )
                        )

                elif request.entity_type == "audit_records":
                    audit = AuditRecord.model_validate(mapped)
                    existing = db.execute(
                        select(AuditChainRecord).where(AuditChainRecord.record_hash == audit.record_hash)
                    ).scalars().first()
                    if not existing:
                        db.add(
                            AuditChainRecord(
                                id=audit.record_id,
                                event_type=audit.event_type,
                                correlation_id=audit.correlation_id,
                                payload_json=dumps(audit.payload),
                                prev_hash=audit.prev_hash,
                                record_hash=audit.record_hash,
                                created_at=audit.created_at,
                            )
                        )

                elif request.entity_type == "incident_labels":
                    label = IncidentLabel.model_validate(mapped)
                    db.add(
                        IncidentLabelRecord(
                            alert_id=label.alert_id,
                            label=label.label,
                            notes=label.notes,
                            labeled_by=label.labeled_by,
                            created_at=label.labeled_at,
                        )
                    )

                processed += 1
            except Exception as exc:  # noqa: BLE001
                failed += 1
                failures.append(f"record[{index}]: {exc}")
                if request.validation_strict and not request.skip_errors:
                    raise
                if not request.skip_errors:
                    raise

        db.commit()
        job.status = "completed"
        job.records_processed = processed
        job.records_failed = failed
        job.error_log = "\n".join(failures) if failures else None
        job.completed_at = datetime.now(timezone.utc)
        db.commit()

        envelope = EventEnvelope(
            event_type="data.migration.status",
            entity_id=initiated_by,
            payload={
                "migration_id": job.id,
                "entity_type": job.entity_type,
                "status": job.status,
                "records_total": job.records_total,
                "records_processed": job.records_processed,
                "records_failed": job.records_failed,
            },
        )
        await publisher.publish(Topics.DATA_MIGRATION_STATUS, envelope)
        db.refresh(job)
        return _migration_status_response(job)
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        with SessionLocal() as repair:
            failed_job = repair.get(DataMigrationJob, job.id)
            if failed_job:
                failed_job.status = "failed"
                failed_job.records_processed = processed
                failed_job.records_failed = failed or 1
                failed_job.error_log = str(exc)
                failed_job.completed_at = datetime.now(timezone.utc)
                repair.commit()
                repair.refresh(failed_job)
                return _migration_status_response(failed_job)
        raise HTTPException(status_code=500, detail=f"import failed: {exc}") from exc


@app.get("/data/import/status/{migration_id}")
async def import_status(
    migration_id: str,
    _: dict = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db_session),
) -> MigrationStatusResponse:
    job = db.get(DataMigrationJob, migration_id)
    if not job:
        raise HTTPException(status_code=404, detail="migration job not found")
    return _migration_status_response(job)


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
