from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from shared.contracts.adbis_contracts import EnrichedAlert, EventEnvelope, ResponseAction, Topics
from shared.lib.adbis_shared.kafka_bus import EventPublisher
from shared.lib.adbis_shared.models import Policy, ResponseActionIdempotency
from shared.lib.adbis_shared.settings import Settings

from services.ards.adapters import KeycloakAdminAdapter, KubernetesIsolationAdapter


@dataclass
class PolicyDecision:
    should_auto_respond: bool


class ARDSService:
    def __init__(self, settings: Settings, publisher: EventPublisher, db: Session):
        self.settings = settings
        self.publisher = publisher
        self.db = db
        self.keycloak = KeycloakAdminAdapter(settings)
        self.kube = KubernetesIsolationAdapter(settings)

    def _policy_decision(self, severity: str) -> PolicyDecision:
        policy = self.db.execute(select(Policy).order_by(Policy.created_at.desc())).scalars().first()
        if not policy:
            return PolicyDecision(should_auto_respond=(severity == "CRITICAL"))
        if severity == "CRITICAL":
            return PolicyDecision(should_auto_respond=policy.critical_auto_response)
        if severity == "HIGH":
            return PolicyDecision(should_auto_respond=policy.high_auto_response)
        return PolicyDecision(should_auto_respond=False)

    def _idempotency_seen(self, key: str) -> bool:
        existing = self.db.execute(
            select(ResponseActionIdempotency).where(ResponseActionIdempotency.idempotency_key == key)
        ).scalars().first()
        return existing is not None

    def _record_idempotency(self, key: str, status: str, detail: str) -> None:
        self.db.add(ResponseActionIdempotency(idempotency_key=key, status=status, detail=detail))
        self.db.commit()

    async def handle_alert(self, enriched: EnrichedAlert, correlation_id: str) -> list[ResponseAction]:
        alert = enriched.alert
        decision = self._policy_decision(alert.severity)
        if not decision.should_auto_respond:
            manual = ResponseAction(
                alert_id=alert.alert_id,
                entity_id=alert.entity_id,
                action_type="manual_review",
                status="deferred",
                detail="policy requires manual approval",
            )
            await self._publish(manual, correlation_id)
            return [manual]

        actions: list[ResponseAction] = []
        principal = alert.entity_id

        idempotency_key = f"{alert.alert_id}:session"
        if self._idempotency_seen(idempotency_key):
            actions.append(
                ResponseAction(
                    alert_id=alert.alert_id,
                    entity_id=alert.entity_id,
                    action_type="session_kill",
                    status="skipped",
                    detail="already processed",
                )
            )
        else:
            session_result = await self.keycloak.kill_sessions_and_revoke_tokens(principal)
            self._record_idempotency(idempotency_key, session_result.status, session_result.detail)
            actions.append(
                ResponseAction(
                    alert_id=alert.alert_id,
                    entity_id=alert.entity_id,
                    action_type="session_kill",
                    status=session_result.status,
                    detail=session_result.detail,
                )
            )
            actions.append(
                ResponseAction(
                    alert_id=alert.alert_id,
                    entity_id=alert.entity_id,
                    action_type="tokens_revoke",
                    status=session_result.status,
                    detail=session_result.detail,
                )
            )

        lock_key = f"{alert.alert_id}:lock"
        if not self._idempotency_seen(lock_key):
            lock_result = await self.keycloak.lock_account(principal)
            self._record_idempotency(lock_key, lock_result.status, lock_result.detail)
            actions.append(
                ResponseAction(
                    alert_id=alert.alert_id,
                    entity_id=alert.entity_id,
                    action_type="account_lock",
                    status=lock_result.status,
                    detail=lock_result.detail,
                )
            )

        isolate_result = await self.kube.isolate(namespace="default", app_label=principal.replace("@", "-"))
        actions.append(
            ResponseAction(
                alert_id=alert.alert_id,
                entity_id=alert.entity_id,
                action_type="network_isolate",
                status=isolate_result.status,
                detail=isolate_result.detail,
            )
        )

        for action in actions:
            await self._publish(action, correlation_id)
        return actions

    async def _publish(self, action: ResponseAction, correlation_id: str) -> None:
        envelope = EventEnvelope(
            event_type="response.actions",
            entity_id=action.entity_id,
            correlation_id=correlation_id,
            payload=action.model_dump(mode="json"),
        )
        await self.publisher.publish(Topics.RESPONSE_ACTIONS, envelope)
