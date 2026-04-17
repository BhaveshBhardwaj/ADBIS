from __future__ import annotations

import asyncio
import logging

from shared.contracts.adbis_contracts import Topics
from shared.lib.adbis_shared.database import SessionLocal
from shared.lib.adbis_shared.kafka_bus import EventConsumer, EventPublisher
from shared.lib.adbis_shared.logging import setup_logging
from shared.lib.adbis_shared.settings import get_settings

from services.learning.service import LearningService


LOGGER = logging.getLogger(__name__)


async def consume_retrain_requests(service: LearningService) -> None:
    settings = get_settings()
    consumer = EventConsumer(
        settings,
        Topics.MODEL_RETRAIN_REQUESTS,
        f"{settings.kafka_group_prefix}-learning-retrain",
    )
    await consumer.start()
    try:
        async for message in consumer.messages():
            trace_id = message.get("trace_id", "")
            try:
                await service.maybe_promote(message["correlation_id"])
            except Exception as exc:  # noqa: BLE001
                LOGGER.exception("learning retrain processing failed", extra={"trace_id": trace_id})
                try:
                    await service.publisher.publish_dlq(
                        consumer.topic,
                        message,
                        str(exc),
                        trace_id=trace_id,
                    )
                except Exception:  # noqa: BLE001
                    LOGGER.exception("learning failed to publish dlq event", extra={"trace_id": trace_id})
            finally:
                if not consumer.auto_commit:
                    await consumer.commit()
    finally:
        await consumer.stop()


async def consume_labels(service: LearningService) -> None:
    settings = get_settings()
    consumer = EventConsumer(
        settings,
        Topics.INCIDENT_LABELS,
        f"{settings.kafka_group_prefix}-learning-labels",
    )
    await consumer.start()
    try:
        async for message in consumer.messages():
            trace_id = message.get("trace_id", "")
            try:
                LOGGER.info("incident label ingested", extra={"trace_id": trace_id})
            except Exception as exc:  # noqa: BLE001
                LOGGER.exception("learning label processing failed", extra={"trace_id": trace_id})
                try:
                    await service.publisher.publish_dlq(
                        consumer.topic,
                        message,
                        str(exc),
                        trace_id=trace_id,
                    )
                except Exception:  # noqa: BLE001
                    LOGGER.exception("learning failed to publish dlq event", extra={"trace_id": trace_id})
            finally:
                if not consumer.auto_commit:
                    await consumer.commit()
    finally:
        await consumer.stop()


async def run() -> None:
    settings = get_settings()
    setup_logging(settings.log_level)
    publisher = EventPublisher(settings)
    await publisher.start()
    db = SessionLocal()
    service = LearningService(publisher, db)

    LOGGER.info("learning worker started", extra={"trace_id": ""})
    try:
        await asyncio.gather(consume_retrain_requests(service), consume_labels(service))
    finally:
        db.close()
        await publisher.stop()


if __name__ == "__main__":
    asyncio.run(run())
