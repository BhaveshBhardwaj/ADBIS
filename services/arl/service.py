from __future__ import annotations

import asyncio

from openai import AsyncOpenAI
from pydantic import BaseModel

from shared.contracts.adbis_contracts import Alert, EnrichedAlert, EventEnvelope, Topics
from shared.lib.adbis_shared.circuit_breaker import CircuitBreaker, CircuitBreakerOpen
from shared.lib.adbis_shared.kafka_bus import EventPublisher
from shared.lib.adbis_shared.settings import Settings


class ExplanationResult(BaseModel):
    explanation: str


class ARLService:
    def __init__(self, settings: Settings, publisher: EventPublisher):
        self.settings = settings
        self.publisher = publisher
        self.breaker = CircuitBreaker(threshold=3, reset_after_seconds=20)
        self.client = AsyncOpenAI(api_key=settings.openai_api_key) if settings.openai_api_key else None

    @staticmethod
    def _fallback(alert: Alert) -> str:
        return (
            f"Fallback explanation: entity {alert.entity_id} flagged with risk {alert.risk_score} "
            f"({alert.severity}) due to deviations {alert.deviations.get('reasons', [])}."
        )

    async def _call_openai(self, alert: Alert) -> str:
        if not self.client:
            raise RuntimeError("openai key missing")

        response = await asyncio.wait_for(
            self.client.responses.parse(
                model=self.settings.openai_model,
                input=[
                    {
                        "role": "system",
                        "content": "You explain cybersecurity anomalies clearly and briefly.",
                    },
                    {
                        "role": "user",
                        "content": (
                            "Explain this anomaly with confidence and next action: "
                            f"{alert.model_dump_json()}"
                        ),
                    },
                ],
                text_format=ExplanationResult,
            ),
            timeout=self.settings.openai_timeout_seconds,
        )
        parsed = response.output_parsed
        if isinstance(parsed, ExplanationResult):
            return parsed.explanation
        return self._fallback(alert)

    async def enrich_alert(self, alert: Alert, correlation_id: str) -> EnrichedAlert:
        llm_status = "success"
        try:
            explanation = await self.breaker.run(self._call_openai, alert)
        except (TimeoutError, RuntimeError, CircuitBreakerOpen, Exception):  # noqa: PERF203, BLE001
            explanation = self._fallback(alert)
            llm_status = "fallback"

        enriched = EnrichedAlert(alert=alert, explanation=explanation, llm_status=llm_status)
        envelope = EventEnvelope(
            event_type="alerts.enriched",
            entity_id=alert.entity_id,
            correlation_id=correlation_id,
            payload=enriched.model_dump(mode="json"),
        )
        await self.publisher.publish(Topics.ALERTS_ENRICHED, envelope)
        return enriched
