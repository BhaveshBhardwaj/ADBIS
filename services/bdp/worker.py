from __future__ import annotations

import asyncio
import logging

from shared.contracts.adbis_contracts import Topics
from shared.lib.adbis_shared.kafka_bus import EventConsumer, EventPublisher
from shared.lib.adbis_shared.logging import setup_logging
from shared.lib.adbis_shared.settings import get_settings

from services.bdp.service import BDPService


LOGGER = logging.getLogger(__name__)


async def consume_profiles(service: BDPService) -> None:
    settings = get_settings()
    consumer = EventConsumer(
        settings,
        Topics.TELEMETRY_NORMALIZED,
        f"{settings.kafka_group_prefix}-bdp",
    )
    await consumer.start()
    try:
        async for message in consumer.messages():
            trace_id = message.get("trace_id", "")
            try:
                await service.update_profile(message["payload"], message["correlation_id"])
            except Exception as exc:  # noqa: BLE001
                LOGGER.exception("bdp failed to process message", extra={"trace_id": trace_id})
                try:
                    await service.publisher.publish_dlq(
                        consumer.topic,
                        message,
                        str(exc),
                        trace_id=trace_id,
                    )
                except Exception:  # noqa: BLE001
                    LOGGER.exception("bdp failed to publish dlq event", extra={"trace_id": trace_id})
            finally:
                if not consumer.auto_commit:
                    await consumer.commit()
    finally:
        await consumer.stop()


async def checkpoint_loop(service: BDPService) -> None:
    while True:
        try:
            count = await service.checkpoint_all_profiles()
            LOGGER.info("bdp checkpoint complete", extra={"trace_id": "", "count": count})
        except Exception:  # noqa: BLE001
            LOGGER.exception("bdp checkpoint failed", extra={"trace_id": ""})
        await asyncio.sleep(6 * 60 * 60)


async def run() -> None:
    settings = get_settings()
    setup_logging(settings.log_level)
    publisher = EventPublisher(settings)
    await publisher.start()
    service = BDPService(publisher)

    LOGGER.info("bdp worker started", extra={"trace_id": ""})
    try:
        await asyncio.gather(consume_profiles(service), checkpoint_loop(service))
    finally:
        await publisher.stop()


if __name__ == "__main__":
    asyncio.run(run())
