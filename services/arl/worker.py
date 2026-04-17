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
            trace_id = message.get("trace_id", "")
            try:
                alert = Alert.model_validate(message["payload"])
                if alert.risk_score >= 60:
                    await service.enrich_alert(alert, message["correlation_id"])
            except Exception as exc:  # noqa: BLE001
                LOGGER.exception("arl failed to process message", extra={"trace_id": trace_id})
                try:
                    await publisher.publish_dlq(
                        consumer.topic,
                        message,
                        str(exc),
                        trace_id=trace_id,
                    )
                except Exception:  # noqa: BLE001
                    LOGGER.exception("arl failed to publish dlq event", extra={"trace_id": trace_id})
            finally:
                if not consumer.auto_commit:
                    await consumer.commit()
    finally:
        await consumer.stop()
        await publisher.stop()


if __name__ == "__main__":
    asyncio.run(run())
