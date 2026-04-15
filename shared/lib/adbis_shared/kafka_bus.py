from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from typing import Any

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer

from shared.contracts.adbis_contracts import EventEnvelope
from shared.lib.adbis_shared.jsonutil import dumps, loads
from shared.lib.adbis_shared.settings import Settings


LOGGER = logging.getLogger(__name__)


class EventPublisher:
    def __init__(self, settings: Settings):
        self._settings = settings
        self._producer: AIOKafkaProducer | None = None

    async def start(self) -> None:
        if not self._settings.enable_kafka:
            return
        self._producer = AIOKafkaProducer(
            bootstrap_servers=self._settings.kafka_bootstrap_servers,
            value_serializer=lambda v: dumps(v).encode("utf-8"),
            linger_ms=5,
        )
        await self._producer.start()

    async def stop(self) -> None:
        if self._producer:
            await self._producer.stop()

    async def publish(self, topic: str, envelope: EventEnvelope | dict[str, Any]) -> None:
        payload = envelope.model_dump(mode="json") if isinstance(envelope, EventEnvelope) else envelope
        if not self._settings.enable_kafka or not self._producer:
            LOGGER.info("kafka disabled, skipping publish", extra={"trace_id": payload.get("trace_id", "")})
            return
        await self._producer.send_and_wait(topic, payload)


class EventConsumer:
    def __init__(self, settings: Settings, topic: str, group_id: str):
        self._settings = settings
        self._topic = topic
        self._group_id = group_id
        self._consumer: AIOKafkaConsumer | None = None

    async def start(self) -> None:
        self._consumer = AIOKafkaConsumer(
            self._topic,
            bootstrap_servers=self._settings.kafka_bootstrap_servers,
            group_id=self._group_id,
            value_deserializer=lambda b: loads(b.decode("utf-8")),
            enable_auto_commit=True,
            auto_offset_reset="earliest",
        )
        await self._consumer.start()

    async def stop(self) -> None:
        if self._consumer:
            await self._consumer.stop()

    async def messages(self) -> AsyncIterator[dict[str, Any]]:
        if not self._consumer:
            return
        while True:
            result = await self._consumer.getmany(timeout_ms=1000)
            for _, records in result.items():
                for record in records:
                    yield record.value
            await asyncio.sleep(0)
