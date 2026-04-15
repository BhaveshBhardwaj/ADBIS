from __future__ import annotations

import asyncio
import logging

from shared.contracts.adbis_contracts import Topics
from shared.lib.adbis_shared.kafka_bus import EventConsumer
from shared.lib.adbis_shared.logging import setup_logging
from shared.lib.adbis_shared.settings import get_settings


LOGGER = logging.getLogger(__name__)


async def run() -> None:
    settings = get_settings()
    setup_logging(settings.log_level)
    consumer = EventConsumer(settings, Topics.TELEMETRY_RAW, f"{settings.kafka_group_prefix}-ingestion")
    await consumer.start()
    LOGGER.info("ingestion worker started", extra={"trace_id": ""})
    try:
        async for message in consumer.messages():
            LOGGER.info(
                "ingestion observed raw telemetry",
                extra={"trace_id": message.get("trace_id", "")},
            )
    finally:
        await consumer.stop()


if __name__ == "__main__":
    asyncio.run(run())
