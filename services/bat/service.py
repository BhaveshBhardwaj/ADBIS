from __future__ import annotations

import hashlib

from sqlalchemy import select
from sqlalchemy.orm import Session

from shared.contracts.adbis_contracts import AuditRecord, EventEnvelope, Topics
from shared.lib.adbis_shared.es_client import get_es_client
from shared.lib.adbis_shared.jsonutil import dumps
from shared.lib.adbis_shared.kafka_bus import EventPublisher
from shared.lib.adbis_shared.models import AuditChainRecord


class FabricSink:
    """Pluggable Hyperledger sink interface (deferred in MVP)."""

    async def write(self, record: AuditRecord) -> None:
        return None


class BATService:
    def __init__(self, publisher: EventPublisher, db: Session, fabric: FabricSink | None = None):
        self.publisher = publisher
        self.db = db
        self.fabric = fabric or FabricSink()
        self.es = get_es_client()

    def _last_hash(self) -> str:
        last = self.db.execute(
            select(AuditChainRecord).order_by(AuditChainRecord.created_at.desc())
        ).scalars().first()
        return last.record_hash if last else "0" * 64

    async def append(self, event_type: str, correlation_id: str, payload: dict, entity_id: str) -> AuditRecord:
        prev_hash = self._last_hash()
        material = f"{prev_hash}:{event_type}:{correlation_id}:{dumps(payload)}"
        record_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()

        audit = AuditRecord(
            event_type=event_type,
            correlation_id=correlation_id,
            payload=payload,
            prev_hash=prev_hash,
            record_hash=record_hash,
        )

        self.db.add(
            AuditChainRecord(
                event_type=event_type,
                correlation_id=correlation_id,
                payload_json=dumps(payload),
                prev_hash=prev_hash,
                record_hash=record_hash,
            )
        )
        self.db.commit()

        self.es.index(index="adbis-audit", id=audit.record_id, document=audit.model_dump(mode="json"))
        await self.fabric.write(audit)

        envelope = EventEnvelope(
            event_type="audit.events",
            entity_id=entity_id,
            correlation_id=correlation_id,
            payload=audit.model_dump(mode="json"),
        )
        await self.publisher.publish(Topics.AUDIT_EVENTS, envelope)
        return audit
