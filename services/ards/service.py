from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from shared.contracts.adbis_contracts import EnrichedAlert, EventEnvelope, ResponseAction, Topics
from shared.lib.adbis_shared.jsonutil import dumps, loads
from shared.lib.adbis_shared.kafka_bus import EventPublisher
from shared.lib.adbis_shared.models import (
    HoneypotEngagement,
    HoneypotLure,
    Policy,
    ResponseActionIdempotency,
)
from shared.lib.adbis_shared.settings import Settings

from services.ards.adapters import KeycloakAdminAdapter, KubernetesIsolationAdapter


@dataclass
class PolicyDecision:
    should_auto_respond: bool
    exfiltration_block_enabled: bool = False
    honeypot_engagement_enabled: bool = False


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
            return PolicyDecision(
                should_auto_respond=policy.critical_auto_response,
                exfiltration_block_enabled=policy.exfiltration_block_enabled,
                honeypot_engagement_enabled=policy.honeypot_engagement_enabled,
            )
        if severity == "HIGH":
            return PolicyDecision(
                should_auto_respond=policy.high_auto_response,
                exfiltration_block_enabled=policy.exfiltration_block_enabled,
                honeypot_engagement_enabled=policy.honeypot_engagement_enabled,
            )
        return PolicyDecision(should_auto_respond=False)

    def _idempotency_seen(self, key: str) -> bool:
        existing = self.db.execute(
            select(ResponseActionIdempotency).where(ResponseActionIdempotency.idempotency_key == key)
        ).scalars().first()
        return existing is not None

    def _record_idempotency(self, key: str, status: str, detail: str) -> None:
        self.db.add(ResponseActionIdempotency(idempotency_key=key, status=status, detail=detail))
        self.db.commit()

    @staticmethod
    def _looks_like_exfiltration(alert: EnrichedAlert) -> bool:
        reasons = set(alert.alert.deviations.get("reasons", []))
        return bool(
            reasons.intersection(
                {
                    "access_spike",
                    "high_sensitivity_access",
                    "new_geo",
                    "potential_data_breach",
                    "bulk_sensitive_access",
                    "exfil_pattern",
                    "browser_dna_drift",
                    "cookie_rotation",
                }
            )
        )

    @staticmethod
    def _needs_step_up_2fa(enriched: EnrichedAlert) -> bool:
        reasons = set(enriched.alert.deviations.get("reasons", []))
        if enriched.alert.severity == "CRITICAL":
            return True
        return bool(
            reasons.intersection(
                {
                    "repeated_2fa_failure",
                    "browser_dna_drift",
                    "cookie_rotation",
                    "new_device_fingerprint",
                    "behavior_drift",
                    "potential_data_breach",
                }
            )
        )

    def _select_honeypot_lure(self, event_payload: dict[str, Any]) -> HoneypotLure | None:
        lures = self.db.execute(
            select(HoneypotLure).where(HoneypotLure.enabled.is_(True)).order_by(HoneypotLure.created_at.desc())
        ).scalars().all()
        if not lures:
            return None

        resource = str(event_payload.get("resource", "")).lower()
        for lure in lures:
            conditions = loads(lure.trigger_conditions_json)
            trigger_contains = str(conditions.get("trigger_contains", "")).strip().lower()
            if trigger_contains and trigger_contains in resource:
                return lure
        return lures[0]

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

        two_factor_key = f"{alert.alert_id}:2fa"
        if self._needs_step_up_2fa(enriched):
            if self._idempotency_seen(two_factor_key):
                actions.append(
                    ResponseAction(
                        alert_id=alert.alert_id,
                        entity_id=alert.entity_id,
                        action_type="step_up_2fa",
                        status="skipped",
                        detail="already processed",
                    )
                )
            else:
                two_factor_result = await self.keycloak.require_two_factor_setup(principal)
                self._record_idempotency(two_factor_key, two_factor_result.status, two_factor_result.detail)
                actions.append(
                    ResponseAction(
                        alert_id=alert.alert_id,
                        entity_id=alert.entity_id,
                        action_type="step_up_2fa",
                        status=two_factor_result.status,
                        detail=two_factor_result.detail,
                    )
                )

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

        if decision.exfiltration_block_enabled and self._looks_like_exfiltration(enriched):
            exfil_key = f"{alert.alert_id}:exfiltration"
            if self._idempotency_seen(exfil_key):
                actions.append(
                    ResponseAction(
                        alert_id=alert.alert_id,
                        entity_id=alert.entity_id,
                        action_type="exfiltration_block",
                        status="skipped",
                        detail="already processed",
                    )
                )
            else:
                detail = "data exfiltration block policy applied"
                self._record_idempotency(exfil_key, "executed", detail)
                actions.append(
                    ResponseAction(
                        alert_id=alert.alert_id,
                        entity_id=alert.entity_id,
                        action_type="exfiltration_block",
                        status="executed",
                        detail=detail,
                    )
                )

        if decision.honeypot_engagement_enabled:
            event_payload = alert.deviations.get("event", {})
            lure = self._select_honeypot_lure(event_payload if isinstance(event_payload, dict) else {})
            honeypot_key = f"{alert.alert_id}:honeypot"

            if self._idempotency_seen(honeypot_key):
                actions.append(
                    ResponseAction(
                        alert_id=alert.alert_id,
                        entity_id=alert.entity_id,
                        action_type="deception_engagement",
                        status="skipped",
                        detail="already processed",
                    )
                )
            elif lure:
                self.db.add(
                    HoneypotEngagement(
                        lure_id=lure.id,
                        entity_id=alert.entity_id,
                        correlation_id=correlation_id,
                        detected_access_json=dumps(event_payload if isinstance(event_payload, dict) else {}),
                    )
                )
                self.db.commit()

                detail = f"honeypot engaged with lure '{lure.resource_name}'"
                self._record_idempotency(honeypot_key, "executed", detail)
                action = ResponseAction(
                    alert_id=alert.alert_id,
                    entity_id=alert.entity_id,
                    action_type="deception_engagement",
                    status="executed",
                    detail=detail,
                )
                actions.append(action)
                await self._publish_deception_engagement(action, correlation_id, lure.id)
            else:
                actions.append(
                    ResponseAction(
                        alert_id=alert.alert_id,
                        entity_id=alert.entity_id,
                        action_type="deception_engagement",
                        status="deferred",
                        detail="no active honeypot lure configured",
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

    async def _publish_deception_engagement(
        self,
        action: ResponseAction,
        correlation_id: str,
        lure_id: str,
    ) -> None:
        envelope = EventEnvelope(
            event_type="deception.engagements",
            entity_id=action.entity_id,
            correlation_id=correlation_id,
            payload={
                "action": action.model_dump(mode="json"),
                "lure_id": lure_id,
            },
        )
        await self.publisher.publish(Topics.DECEPTION_ENGAGEMENTS, envelope)
