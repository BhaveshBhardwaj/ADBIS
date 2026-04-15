from pydantic import BaseModel, Field

from shared.contracts.adbis_contracts import IncidentLabel, TelemetryEvent


class TelemetryBatchRequest(BaseModel):
    events: list[TelemetryEvent] = Field(default_factory=list)


class PolicyCreateRequest(BaseModel):
    name: str
    high_auto_response: bool = False
    critical_auto_response: bool = True


class PolicyUpdateRequest(BaseModel):
    high_auto_response: bool | None = None
    critical_auto_response: bool | None = None


class IncidentLabelRequest(BaseModel):
    label: IncidentLabel


class RetrainRequestBody(BaseModel):
    reason: str
