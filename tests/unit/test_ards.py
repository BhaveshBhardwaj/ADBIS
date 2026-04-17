from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from shared.contracts.adbis_contracts import Alert, EnrichedAlert
from shared.lib.adbis_shared.database import Base
from shared.lib.adbis_shared.jsonutil import dumps
from shared.lib.adbis_shared.models import HoneypotLure, Policy
from shared.lib.adbis_shared.settings import Settings

from services.ards.service import ARDSService


class DummyPublisher:
    def __init__(self):
        self.messages = []

    async def publish(self, topic: str, envelope):
        self.messages.append((topic, envelope))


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

    assert any(a.action_type == "step_up_2fa" and a.status == "executed" for a in first)
    assert any(a.action_type == "step_up_2fa" and a.status == "skipped" for a in second)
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


async def test_ards_mitigation_and_honeypot_actions_enabled() -> None:
    engine = create_engine("sqlite+pysqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    db = Session()

    db.add(
        Policy(
            name="mitigation-default",
            high_auto_response=True,
            critical_auto_response=True,
            exfiltration_block_enabled=True,
            honeypot_engagement_enabled=True,
        )
    )
    db.add(
        HoneypotLure(
            lure_type="decoy_file_resource",
            resource_name="decoy/hr_salary_2026.xlsx",
            trigger_conditions_json=dumps({"trigger_contains": "salary"}),
            enabled=True,
            created_by="tester",
        )
    )
    db.commit()

    publisher = DummyPublisher()
    service = ARDSService(Settings(enable_kube_isolation=False), publisher, db)
    service.keycloak = DummyKC()
    service.kube = DummyKube()

    critical = EnrichedAlert(
        alert=Alert(
            alert_id="a3",
            entity_id="user@example.com",
            risk_score=96,
            severity="CRITICAL",
            model_scores={"x": 1.0},
            deviations={
                "reasons": ["access_spike", "high_sensitivity_access"],
                "event": {"resource": "hr/salary_2026.xlsx"},
            },
        ),
        explanation="x",
        llm_status="fallback",
    )

    actions = await service.handle_alert(critical, "corr-3")
    action_types = {a.action_type for a in actions}

    assert "exfiltration_block" in action_types
    assert "deception_engagement" in action_types
