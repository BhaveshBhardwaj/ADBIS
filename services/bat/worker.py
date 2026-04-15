from __future__ import annotations

import asyncio
import logging

from shared.contracts.adbis_contracts import Topics
from shared.lib.adbis_shared.database import SessionLocal
from shared.lib.adbis_shared.kafka_bus import EventConsumer, EventPublisher
from shared.lib.adbis_shared.logging import setup_logging
from shared.lib.adbis_shared.settings import get_settings

from services.bat.service import BATService


LOGGER = logging.getLogger(__name__)


async def run_consumer(service: BATService, topic: str, group_id: str) -> None:
    settings = get_settings()
    consumer = EventConsumer(settings, topic, group_id)
    await consumer.start()
    try:
        async for message in consumer.messages():
            await service.append(
                event_type=message["event_type"],
                correlation_id=message["correlation_id"],
                payload=message["payload"],
                entity_id=message["entity_id"],
            )
    finally:
        await consumer.stop()


async def run() -> None:
    settings = get_settings()
    setup_logging(settings.log_level)
    publisher = EventPublisher(settings)
    await publisher.start()
    db = SessionLocal()
    service = BATService(publisher=publisher, db=db)

    LOGGER.info("bat worker started", extra={"trace_id": ""})
    try:
        await asyncio.gather(
            run_consumer(service, Topics.ALERTS_GENERATED, f"{settings.kafka_group_prefix}-bat-alerts"),
            run_consumer(service, Topics.RESPONSE_ACTIONS, f"{settings.kafka_group_prefix}-bat-response"),
            run_consumer(service, Topics.MODEL_PROMOTIONS, f"{settings.kafka_group_prefix}-bat-model"),
        )
    finally:
        db.close()
        await publisher.stop()


if __name__ == "__main__":
    asyncio.run(run())
