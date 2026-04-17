from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class EventEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    event_type: str
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    entity_id: str
    correlation_id: str = Field(default_factory=lambda: str(uuid4()))
    trace_id: str = Field(default_factory=lambda: str(uuid4()))
    payload: dict[str, Any]
    schema_version: str = "1.0"


class TelemetryEvent(BaseModel):
    model_config = ConfigDict(extra="allow")

    source: str
    user_id: str
    ip: str
    user_agent: str
    event_type: str
    resource: str
    sensitivity: Literal["low", "medium", "high"] = "low"
    access_count: int = 1
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    geo: str | None = None
    device_fingerprint: str | None = None
    session_cookie_hash: str | None = None
    browser_dna: str | None = None
    behavior_velocity: float | None = None
    behavior_anomaly_score: float | None = None
    failed_2fa_attempts: int | None = None


class ProfileSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_id: str
    login_hours_histogram: dict[str, int] = Field(default_factory=dict)
    geo_histogram: dict[str, int] = Field(default_factory=dict)
    sensitivity_distribution: dict[str, int] = Field(default_factory=dict)
    fingerprint_histogram: dict[str, int] = Field(default_factory=dict)
    cookie_histogram: dict[str, int] = Field(default_factory=dict)
    browser_dna_histogram: dict[str, int] = Field(default_factory=dict)
    avg_behavior_velocity: float = 0
    avg_behavior_anomaly_score: float = 0
    avg_access_count: float = 0
    event_count: int = 0
    sequence_window: list[str] = Field(default_factory=list)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AnomalyScore(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_id: str
    isolation_forest: float
    heuristic_score: float
    lstm_score: float
    gnn_score: float
    risk_score: int
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    reasons: list[str] = Field(default_factory=list)


class Alert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(default_factory=lambda: f"ALT-{uuid4()}")
    entity_id: str
    risk_score: int
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    model_scores: dict[str, float]
    deviations: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EnrichedAlert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert: Alert
    explanation: str
    llm_status: Literal["success", "fallback"]
    enriched_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ResponseAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: str = Field(default_factory=lambda: str(uuid4()))
    alert_id: str
    entity_id: str
    action_type: Literal[
        "session_kill",
        "tokens_revoke",
        "account_lock",
        "network_isolate",
        "step_up_2fa",
        "exfiltration_block",
        "deception_engagement",
        "manual_review",
    ]
    status: Literal["executed", "failed", "deferred", "skipped"]
    detail: str
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AuditRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_id: str = Field(default_factory=lambda: str(uuid4()))
    event_type: str
    correlation_id: str
    payload: dict[str, Any]
    prev_hash: str
    record_hash: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class IncidentLabel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: str
    label: Literal["true_positive", "false_positive", "false_negative"]
    notes: str | None = None
    labeled_by: str
    labeled_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class RetrainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(default_factory=lambda: str(uuid4()))
    triggered_by: str
    reason: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ModelPromotionDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_name: str
    candidate_version: str
    production_version: str | None = None
    promoted: bool
    metrics: dict[str, float] = Field(default_factory=dict)
    decided_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DataMigrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(default_factory=lambda: str(uuid4()))
    operation: Literal["import", "export"]
    entity_type: Literal["alerts", "audit_records", "incident_labels"]
    initiated_by: str
    options: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DataMigrationStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str
    status: Literal["queued", "in_progress", "completed", "failed"]
    records_total: int = 0
    records_processed: int = 0
    records_failed: int = 0
    detail: str | None = None
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
