from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from shared.contracts.adbis_contracts import EventEnvelope, TelemetryEvent


def test_event_envelope_schema_defaults() -> None:
    envelope = EventEnvelope(
        event_type="telemetry.raw",
        entity_id="user-1",
        payload={"k": "v"},
    )
    assert envelope.schema_version == "1.0"
    assert envelope.event_id
    assert envelope.correlation_id


def test_telemetry_validation_rejects_invalid_sensitivity() -> None:
    with pytest.raises(ValidationError):
        TelemetryEvent(
            source="auth",
            user_id="u1",
            ip="127.0.0.1",
            user_agent="ua",
            event_type="login",
            resource="r",
            sensitivity="critical",
            timestamp=datetime.now(timezone.utc),
        )
