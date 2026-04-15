from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from shared.contracts.adbis_contracts import Alert, EnrichedAlert
from shared.lib.adbis_shared.database import Base
from shared.lib.adbis_shared.models import Policy
from shared.lib.adbis_shared.settings import Settings

from services.ards.service import ARDSService


class DummyPublisher:
    def __init__(self):
        self.messages = []

    async def publish(self, topic: str, envelope):
        self.messages.append((topic, envelope))


class DummyKC:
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


async def test_ards_idempotency_and_policy_branching() -> None:
    engine = create_engine("sqlite+pysqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    db = Session()

    db.add(Policy(name="default", high_auto_response=False, critical_auto_response=True))
    db.commit()

    publisher = DummyPublisher()
    service = ARDSService(Settings(enable_kube_isolation=False), publisher, db)
    service.keycloak = DummyKC()
    service.kube = DummyKube()

    critical = EnrichedAlert(
        alert=Alert(
            alert_id="a1",
            entity_id="user@example.com",
            risk_score=95,
            severity="CRITICAL",
            model_scores={"x": 1.0},
        ),
        explanation="x",
        llm_status="fallback",
    )

    first = await service.handle_alert(critical, "corr-1")
    second = await service.handle_alert(critical, "corr-1")

    assert any(a.action_type == "session_kill" and a.status == "executed" for a in first)
    assert any(a.action_type == "session_kill" and a.status == "skipped" for a in second)

    high = EnrichedAlert(
        alert=Alert(
            alert_id="a2",
            entity_id="user@example.com",
            risk_score=70,
            severity="HIGH",
            model_scores={"x": 0.7},
        ),
        explanation="x",
        llm_status="fallback",
    )
    high_actions = await service.handle_alert(high, "corr-2")
    assert len(high_actions) == 1
    assert high_actions[0].action_type == "manual_review"
