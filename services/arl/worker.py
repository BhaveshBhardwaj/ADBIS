from __future__ import annotations

import asyncio
import logging

from shared.contracts.adbis_contracts import Alert, Topics
from shared.lib.adbis_shared.kafka_bus import EventConsumer, EventPublisher
from shared.lib.adbis_shared.logging import setup_logging
from shared.lib.adbis_shared.settings import get_settings

from services.arl.service import ARLService


LOGGER = logging.getLogger(__name__)


async def run() -> None:
    settings = get_settings()
    setup_logging(settings.log_level)
    publisher = EventPublisher(settings)
    await publisher.start()
    consumer = EventConsumer(
        settings,
        Topics.ALERTS_GENERATED,
        f"{settings.kafka_group_prefix}-arl",
    )
    await consumer.start()
    service = ARLService(settings, publisher)

    LOGGER.info("arl worker started", extra={"trace_id": ""})
    try:
        async for message in consumer.messages():
            alert = Alert.model_validate(message["payload"])
            if alert.risk_score < 60:
                continue
            await service.enrich_alert(alert, message["correlation_id"])
    finally:
        await consumer.stop()
        await publisher.stop()


if __name__ == "__main__":
    asyncio.run(run())
