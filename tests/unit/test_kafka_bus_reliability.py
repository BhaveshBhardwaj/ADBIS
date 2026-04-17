from __future__ import annotations

import pytest

from shared.lib.adbis_shared.kafka_bus import EventConsumer, EventPublisher
from shared.lib.adbis_shared.settings import Settings


class FlakyProducer:
    def __init__(self, fail_calls: int):
        self.fail_calls = fail_calls
        self.calls = 0

    async def send_and_wait(self, topic: str, payload: dict):
        self.calls += 1
        if self.calls <= self.fail_calls:
            raise RuntimeError("transient kafka publish failure")
        return {"topic": topic, "payload": payload}


class RecordingProducer:
    def __init__(self):
        self.calls: list[tuple[str, dict]] = []

    async def send_and_wait(self, topic: str, payload: dict):
        self.calls.append((topic, payload))
        return {"topic": topic, "payload": payload}


async def test_event_publisher_retries_then_succeeds() -> None:
    settings = Settings(
        kafka_publish_retry_attempts=3,
        kafka_publish_retry_backoff_seconds=0.01,
        kafka_publish_retry_max_backoff_seconds=0.02,
        kafka_publish_retry_jitter_factor=0.0,
    )
    publisher = EventPublisher(settings)
    producer = FlakyProducer(fail_calls=2)
    publisher._producer = producer

    await publisher.publish("topic-a", {"trace_id": "t1", "value": 1})

    assert producer.calls == 3


async def test_event_publisher_raises_after_retry_exhaustion() -> None:
    settings = Settings(
        kafka_publish_retry_attempts=2,
        kafka_publish_retry_backoff_seconds=0.01,
        kafka_publish_retry_max_backoff_seconds=0.02,
        kafka_publish_retry_jitter_factor=0.0,
    )
    publisher = EventPublisher(settings)
    producer = FlakyProducer(fail_calls=5)
    publisher._producer = producer

    with pytest.raises(RuntimeError, match="failed to publish event"):
        await publisher.publish("topic-b", {"trace_id": "t2", "value": 2})

    assert producer.calls == 2


async def test_event_publisher_publish_dlq_payload_shape() -> None:
    settings = Settings(kafka_dlq_suffix=".dlq")
    publisher = EventPublisher(settings)
    producer = RecordingProducer()
    publisher._producer = producer

    failed_message = {"trace_id": "trace-42", "payload": {"x": 1}}
    await publisher.publish_dlq("alerts.generated", failed_message, "boom", trace_id="trace-42")

    assert len(producer.calls) == 1
    topic, payload = producer.calls[0]
    assert topic == "alerts.generated.dlq"
    assert payload["source_topic"] == "alerts.generated"
    assert payload["error"] == "boom"
    assert payload["message"] == failed_message
    assert payload["trace_id"] == "trace-42"


def test_event_consumer_auto_commit_configuration() -> None:
    settings = Settings(kafka_consumer_auto_commit=False)
    consumer_default = EventConsumer(settings, "topic-x", "group-x")
    consumer_override = EventConsumer(settings, "topic-y", "group-y", auto_commit=True)

    assert consumer_default.topic == "topic-x"
    assert consumer_default.auto_commit is False
    assert consumer_override.auto_commit is True
