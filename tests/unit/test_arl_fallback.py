from shared.contracts.adbis_contracts import Alert
from shared.lib.adbis_shared.settings import Settings

from services.arl.service import ARLService


class DummyPublisher:
    async def publish(self, topic: str, envelope):
        return None


async def test_arl_fallback_when_openai_missing() -> None:
    service = ARLService(Settings(openai_api_key=None), DummyPublisher())
    alert = Alert(
        entity_id="user@example.com",
        risk_score=90,
        severity="CRITICAL",
        model_scores={"isolation_forest": 0.9},
        deviations={"reasons": ["access_spike"]},
    )
    enriched = await service.enrich_alert(alert, "corr-1")
    assert enriched.llm_status == "fallback"
    assert "Fallback explanation" in enriched.explanation
