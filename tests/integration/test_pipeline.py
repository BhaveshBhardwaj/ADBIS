from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from shared.contracts.adbis_contracts import TelemetryEvent
from shared.lib.adbis_shared.database import Base
from shared.lib.adbis_shared.models import Policy
from shared.lib.adbis_shared.settings import Settings

from services.arl.service import ARLService
from services.ards.service import ARDSService
from services.bat.service import BATService
from services.ingestion.service import IngestionService
from services.rtade.service import RTADEService


class MemoryPublisher:
    def __init__(self):
        self.events: list[tuple[str, dict]] = []

    async def publish(self, topic: str, envelope):
        data = envelope.model_dump(mode="json") if hasattr(envelope, "model_dump") else envelope
        self.events.append((topic, data))


class DummyKC:
    async def require_two_factor_setup(self, username: str):
        class R:
            status = "executed"
            detail = f"2fa required {username}"

        return R()

    async def kill_sessions_and_revoke_tokens(self, username: str):
        class R:
            status = "executed"
            detail = f"killed {username}"

        return R()

    async def lock_account(self, username: str):
        class R:
            status = "executed"
            detail = f"locked {username}"

        return R()


class DummyKube:
    async def isolate(self, namespace: str, app_label: str):
        class R:
            status = "deferred"
            detail = "disabled"

        return R()


class DummyES:
    def index(self, index: str, id: str, document: dict):
        return {"ok": True}


async def test_pipeline_correlation_flow() -> None:
    pub = MemoryPublisher()

    ingest = IngestionService(pub)
    rtade = RTADEService(pub)
    arl = ARLService(Settings(openai_api_key=None), pub)

    engine = create_engine("sqlite+pysqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    db = Session()
    db.add(Policy(name="default", high_auto_response=True, critical_auto_response=True))
    db.commit()

    ards = ARDSService(Settings(enable_kube_isolation=False), pub, db)
    ards.keycloak = DummyKC()
    ards.kube = DummyKube()

    bat = BATService(pub, db)
    bat.es = DummyES()

    event = TelemetryEvent(
        source="auth",
        user_id="user@example.com",
        ip="1.2.3.4",
        user_agent="ua",
        event_type="file_read",
        resource="salary.csv",
        sensitivity="high",
        access_count=120,
        geo="Moscow, RU",
    )
    ingest_result = await ingest.ingest_one(event)
    corr = ingest_result["correlation_id"]

    alert = await rtade.score_event(event.model_dump(mode="json"), profile=None, correlation_id=corr)
    enriched = await arl.enrich_alert(alert, corr)

    if alert.severity in {"HIGH", "CRITICAL"}:
        actions = await ards.handle_alert(enriched, corr)
        for action in actions:
            await bat.append("response.actions", corr, action.model_dump(mode="json"), alert.entity_id)

    await bat.append("alerts.generated", corr, alert.model_dump(mode="json"), alert.entity_id)

    topics = [name for name, _ in pub.events]
    assert "telemetry.raw" in topics
    assert "alerts.generated" in topics
    assert "alerts.enriched" in topics
    assert "audit.events" in topics

    audit_events = [ev for topic, ev in pub.events if topic == "audit.events"]
    assert all(ev["correlation_id"] == corr for ev in audit_events)
