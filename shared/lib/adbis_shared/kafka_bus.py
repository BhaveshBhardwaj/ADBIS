from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
import random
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

        attempts = max(1, self._settings.kafka_publish_retry_attempts)
        delay = max(0.01, self._settings.kafka_publish_retry_backoff_seconds)
        max_delay = max(delay, self._settings.kafka_publish_retry_max_backoff_seconds)
        jitter_factor = max(0.0, self._settings.kafka_publish_retry_jitter_factor)

        last_error: Exception | None = None
        for attempt in range(1, attempts + 1):
            try:
                await self._producer.send_and_wait(topic, payload)
                return
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                LOGGER.warning(
                    "kafka publish failed",
                    extra={
                        "trace_id": payload.get("trace_id", ""),
                        "topic": topic,
                        "attempt": attempt,
                        "max_attempts": attempts,
                    },
                )
                if attempt >= attempts:
                    break
                jitter = random.uniform(0.0, delay * jitter_factor)
                await asyncio.sleep(delay + jitter)
                delay = min(delay * 2, max_delay)

        raise RuntimeError(f"failed to publish event to topic '{topic}'") from last_error

    async def publish_dlq(
        self,
        source_topic: str,
        failed_message: dict[str, Any],
        error: str,
        *,
        trace_id: str = "",
    ) -> None:
        dlq_topic = f"{source_topic}{self._settings.kafka_dlq_suffix}"
        payload = {
            "source_topic": source_topic,
            "failed_at": datetime.now(timezone.utc).isoformat(),
            "error": error,
            "message": failed_message,
            "trace_id": trace_id,
        }
        await self.publish(dlq_topic, payload)


class EventConsumer:
    def __init__(self, settings: Settings, topic: str, group_id: str, auto_commit: bool | None = None):
        self._settings = settings
        self._topic = topic
        self._group_id = group_id
        self._auto_commit = (
            self._settings.kafka_consumer_auto_commit if auto_commit is None else auto_commit
        )
        self._consumer: AIOKafkaConsumer | None = None

    async def start(self) -> None:
        self._consumer = AIOKafkaConsumer(
            self._topic,
            bootstrap_servers=self._settings.kafka_bootstrap_servers,
            group_id=self._group_id,
            value_deserializer=lambda b: loads(b.decode("utf-8")),
            enable_auto_commit=self._auto_commit,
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

    async def commit(self) -> None:
        if not self._consumer:
            return
        await self._consumer.commit()

    @property
    def topic(self) -> str:
        return self._topic

    @property
    def auto_commit(self) -> bool:
        return self._auto_commit
