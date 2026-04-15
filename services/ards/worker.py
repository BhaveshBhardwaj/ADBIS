from __future__ import annotations

import asyncio
import logging

from shared.contracts.adbis_contracts import EnrichedAlert, Topics
from shared.lib.adbis_shared.database import SessionLocal
from shared.lib.adbis_shared.kafka_bus import EventConsumer, EventPublisher
from shared.lib.adbis_shared.logging import setup_logging
from shared.lib.adbis_shared.settings import get_settings

from services.ards.service import ARDSService


LOGGER = logging.getLogger(__name__)


async def run() -> None:
    settings = get_settings()
    setup_logging(settings.log_level)
    publisher = EventPublisher(settings)
    await publisher.start()
    db = SessionLocal()
    service = ARDSService(settings, publisher, db)

    consumer = EventConsumer(
        settings,
        Topics.ALERTS_ENRICHED,
        f"{settings.kafka_group_prefix}-ards",
    )
    await consumer.start()

    LOGGER.info("ards worker started", extra={"trace_id": ""})
    try:
        async for message in consumer.messages():
            enriched = EnrichedAlert.model_validate(message["payload"])
            if enriched.alert.severity not in {"HIGH", "CRITICAL"}:
                continue
            await service.handle_alert(enriched, message["correlation_id"])
    finally:
        db.close()
        await consumer.stop()
        await publisher.stop()


if __name__ == "__main__":
    asyncio.run(run())
