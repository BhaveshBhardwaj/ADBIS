from __future__ import annotations

import asyncio
import logging

from shared.contracts.adbis_contracts import Topics
from shared.lib.adbis_shared.kafka_bus import EventConsumer, EventPublisher
from shared.lib.adbis_shared.logging import setup_logging
from shared.lib.adbis_shared.settings import get_settings


LOGGER = logging.getLogger(__name__)


async def run() -> None:
    settings = get_settings()
    setup_logging(settings.log_level)
    publisher = EventPublisher(settings)
    await publisher.start()
    consumer = EventConsumer(settings, Topics.TELEMETRY_RAW, f"{settings.kafka_group_prefix}-ingestion")
    await consumer.start()
    LOGGER.info("ingestion worker started", extra={"trace_id": ""})
    try:
        async for message in consumer.messages():
            trace_id = message.get("trace_id", "")
            try:
                LOGGER.info(
                    "ingestion observed raw telemetry",
                    extra={"trace_id": trace_id},
                )
            except Exception as exc:  # noqa: BLE001
                LOGGER.exception(
                    "ingestion failed to process message",
                    extra={"trace_id": trace_id},
                )
                try:
                    await publisher.publish_dlq(
                        consumer.topic,
                        message,
                        str(exc),
                        trace_id=trace_id,
                    )
                except Exception:  # noqa: BLE001
                    LOGGER.exception(
                        "ingestion failed to publish dlq event",
                        extra={"trace_id": trace_id},
                    )
            finally:
                if not consumer.auto_commit:
                    await consumer.commit()
    finally:
        await consumer.stop()
        await publisher.stop()


if __name__ == "__main__":
    asyncio.run(run())
