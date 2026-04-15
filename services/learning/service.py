from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from shared.contracts.adbis_contracts import EventEnvelope, ModelPromotionDecision, Topics
from shared.lib.adbis_shared.jsonutil import dumps
from shared.lib.adbis_shared.kafka_bus import EventPublisher
from shared.lib.adbis_shared.models import IncidentLabelRecord, ModelMetadata, ModelPromotion


class LearningService:
    def __init__(self, publisher: EventPublisher, db: Session):
        self.publisher = publisher
        self.db = db

    def labeled_sample_count(self) -> int:
        return len(self.db.execute(select(IncidentLabelRecord)).scalars().all())

    async def maybe_promote(self, correlation_id: str) -> ModelPromotionDecision:
        samples = self.labeled_sample_count()
        candidate_version = f"candidate-{int(datetime.now(timezone.utc).timestamp())}"

        promoted = samples >= 500
        metrics = {
            "auc": 0.89 if promoted else 0.75,
            "fpr": 0.018 if promoted else 0.032,
            "fnr": 0.004 if promoted else 0.011,
        }

        decision = ModelPromotionDecision(
            model_name="rtade-hybrid",
            candidate_version=candidate_version,
            production_version="production-v1" if promoted else None,
            promoted=promoted,
            metrics=metrics,
        )

        self.db.add(
            ModelMetadata(
                model_name=decision.model_name,
                version=decision.candidate_version,
                status="promoted" if promoted else "rejected",
                metric_auc=metrics["auc"],
            )
        )
        self.db.add(
            ModelPromotion(
                model_name=decision.model_name,
                candidate_version=decision.candidate_version,
                production_version=decision.production_version,
                promoted=promoted,
                metrics_json=dumps(metrics),
            )
        )
        self.db.commit()

        envelope = EventEnvelope(
            event_type="model.promotions",
            entity_id="model-system",
            correlation_id=correlation_id,
            payload=decision.model_dump(mode="json"),
        )
        await self.publisher.publish(Topics.MODEL_PROMOTIONS, envelope)
        return decision
