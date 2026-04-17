from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from shared.contracts.adbis_contracts import IncidentLabel, TelemetryEvent


class TelemetryBatchRequest(BaseModel):
    events: list[TelemetryEvent] = Field(default_factory=list)


class PolicyCreateRequest(BaseModel):
    name: str
    high_auto_response: bool = False
    critical_auto_response: bool = True
    exfiltration_block_enabled: bool = False
    honeypot_engagement_enabled: bool = False
    redact_export_payloads: bool = True


class PolicyUpdateRequest(BaseModel):
    high_auto_response: bool | None = None
    critical_auto_response: bool | None = None
    exfiltration_block_enabled: bool | None = None
    honeypot_engagement_enabled: bool | None = None
    redact_export_payloads: bool | None = None


class IncidentLabelRequest(BaseModel):
    label: IncidentLabel


class RetrainRequestBody(BaseModel):
    reason: str


class DemoRealtimeRequest(BaseModel):
    source: Literal["github_events"] = "github_events"
    max_events: int = Field(default=25, ge=5, le=200)


class DemoAttackRequest(BaseModel):
    scenario: Literal[
        "lotl_powershell",
        "ssrf_metadata_exfil",
        "data_exfiltration_burst",
        "credential_stuffing",
    ] = "lotl_powershell"
    entity_id: str = "red-team@corp.local"
    max_events: int = Field(default=8, ge=1, le=50)
    auto_response_policy: bool = True
    watch_seconds: float = Field(default=3.0, ge=0.5, le=20.0)


class DataExportRequest(BaseModel):
    entity_type: Literal["alerts", "audit_records", "incident_labels"]
    correlation_id: str | None = None
    severity: str | None = None
    limit: int = Field(default=500, ge=1, le=5000)
    redact_sensitive: bool | None = None


class DataImportRequest(BaseModel):
    entity_type: Literal["alerts", "audit_records", "incident_labels"]
    records: list[dict[str, Any]] = Field(default_factory=list)
    validation_strict: bool = True
    skip_errors: bool = False
    field_mapping: dict[str, str] | None = None


class HoneypotLureCreateRequest(BaseModel):
    lure_type: Literal["decoy_file_resource"] = "decoy_file_resource"
    resource_name: str
    trigger_contains: str | None = None
    enabled: bool = True


class MigrationStatusResponse(BaseModel):
    migration_id: str
    entity_type: str
    operation: str
    status: str
    records_total: int
    records_processed: int
    records_failed: int
    error_log: str | None = None
    started_at: datetime
    completed_at: datetime | None = None


class TwoFactorChallengeRequest(BaseModel):
    entity_id: str
    reason: str = "risk_based_authentication"
    risk_score: int = Field(default=70, ge=0, le=100)
    cookie_hash: str | None = None
    device_fingerprint: str | None = None
    browser_dna: str | None = None
    expires_in_seconds: int = Field(default=300, ge=60, le=1800)


class TwoFactorVerifyRequest(BaseModel):
    challenge_id: str
    otp_code: str = Field(min_length=4, max_length=12)
    cookie_hash: str | None = None
    device_fingerprint: str | None = None
    browser_dna: str | None = None


class TwoFactorChallengeStatusResponse(BaseModel):
    challenge_id: str
    entity_id: str
    status: str
    reason: str
    risk_score: int
    created_at: datetime
    expires_at: datetime
    failed_attempts: int = 0
    mismatch_fields: list[str] = Field(default_factory=list)
    test_otp_code: str | None = None
