from __future__ import annotations

import hashlib
from datetime import timezone
from uuid import uuid4

from shared.contracts.adbis_contracts import EventEnvelope, TelemetryEvent, Topics
from shared.lib.adbis_shared.kafka_bus import EventPublisher


class IngestionService:
    def __init__(self, publisher: EventPublisher):
        self.publisher = publisher

    @staticmethod
    def _normalize(event: TelemetryEvent) -> TelemetryEvent:
        data = event.model_dump()
        data["geo"] = event.geo or "unknown"
        data["device_fingerprint"] = event.device_fingerprint or hashlib.sha256(
            f"{event.user_agent}:{event.ip}".encode("utf-8")
        ).hexdigest()[:24]
        data["session_cookie_hash"] = event.session_cookie_hash or hashlib.sha256(
            f"{event.user_id}:{event.ip}:{event.user_agent}".encode("utf-8")
        ).hexdigest()[:24]
        data["browser_dna"] = event.browser_dna or hashlib.sha256(
            f"{event.user_agent}:{event.device_fingerprint or data['device_fingerprint']}".encode("utf-8")
        ).hexdigest()[:24]
        data["behavior_velocity"] = float(event.behavior_velocity or 0.0)
        data["behavior_anomaly_score"] = min(1.0, max(0.0, float(event.behavior_anomaly_score or 0.0)))
        data["failed_2fa_attempts"] = int(event.failed_2fa_attempts or 0)
        data["timestamp"] = event.timestamp.astimezone(timezone.utc)
        return TelemetryEvent(**data)

    @staticmethod
    def _dedupe_key(event: TelemetryEvent) -> str:
        payload = (
            f"{event.user_id}|{event.ip}|{event.event_type}|{event.resource}|"
            f"{event.session_cookie_hash}|{event.browser_dna}|{event.timestamp.isoformat()}"
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    async def ingest_one(self, event: TelemetryEvent, correlation_id: str | None = None) -> dict:
        normalized = self._normalize(event)
        dedupe_key = self._dedupe_key(normalized)
        corr_id = correlation_id or str(uuid4())

        raw_envelope = EventEnvelope(
            event_type="telemetry.raw",
            entity_id=event.user_id,
            correlation_id=corr_id,
            payload={"dedupe_key": dedupe_key, **event.model_dump(mode="json")},
        )
        norm_envelope = EventEnvelope(
            event_type="telemetry.normalized",
            entity_id=normalized.user_id,
            correlation_id=corr_id,
            payload={"dedupe_key": dedupe_key, **normalized.model_dump(mode="json")},
        )
        await self.publisher.publish(Topics.TELEMETRY_RAW, raw_envelope)
        await self.publisher.publish(Topics.TELEMETRY_NORMALIZED, norm_envelope)
        return {"dedupe_key": dedupe_key, "correlation_id": corr_id}

    async def ingest_batch(self, events: list[TelemetryEvent], correlation_id: str | None = None) -> list[dict]:
        out: list[dict] = []
        for event in events:
            out.append(await self.ingest_one(event, correlation_id=correlation_id))
        return out
