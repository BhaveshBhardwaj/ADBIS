from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import IsolationForest

from shared.contracts.adbis_contracts import Alert, AnomalyScore, EventEnvelope, Topics
from shared.lib.adbis_shared.kafka_bus import EventPublisher
from shared.lib.adbis_shared.scoring import severity_from_score

from services.rtade.adapters import GNNAdapter, LSTMAdapter


@dataclass
class ScoringWeights:
    isolation_forest: float = 0.45
    heuristic: float = 0.25
    lstm: float = 0.20
    gnn: float = 0.10


class RTADEService:
    def __init__(self, publisher: EventPublisher):
        self.publisher = publisher
        self.iforest = IsolationForest(contamination=0.05, random_state=42)
        self.iforest.fit(self._baseline_matrix())
        self.lstm = LSTMAdapter()
        self.gnn = GNNAdapter()
        self.weights = ScoringWeights()

    @staticmethod
    def _baseline_matrix() -> np.ndarray:
        rng = np.random.default_rng(42)
        return rng.normal(loc=0.35, scale=0.1, size=(200, 4))

    @staticmethod
    def _features(event: dict, profile: dict | None) -> np.ndarray:
        access_count = float(event.get("access_count", 1))
        sensitivity = {"low": 0.2, "medium": 0.5, "high": 0.9}.get(event.get("sensitivity", "low"), 0.2)
        hour = float(event.get("timestamp", "2026-01-01T00:00:00+00:00")[11:13]) / 23.0
        avg_access = float((profile or {}).get("avg_access_count", 1.0))
        delta = abs(access_count - avg_access) / max(avg_access, 1.0)
        return np.array([[access_count / 100.0, sensitivity, hour, delta]])

    @staticmethod
    def _heuristic_score(event: dict, profile: dict | None) -> tuple[float, list[str]]:
        reasons: list[str] = []
        score = 0.15

        resource_value = str(event.get("resource", "")).lower()
        event_type = str(event.get("event_type", "")).lower()
        access_count = float(event.get("access_count", 1))
        avg_access = float((profile or {}).get("avg_access_count", 1))
        if access_count > max(10, avg_access * 4):
            score += 0.5
            reasons.append("access_spike")

        sensitivity = event.get("sensitivity", "low")
        if sensitivity == "high":
            score += 0.2
            reasons.append("high_sensitivity_access")

        geo = event.get("geo", "unknown")
        known_geos = set((profile or {}).get("geo_histogram", {}).keys())
        if known_geos and geo not in known_geos:
            score += 0.2
            reasons.append("new_geo")

        fingerprint = event.get("device_fingerprint")
        known_fingerprints = set((profile or {}).get("fingerprint_histogram", {}).keys())
        if known_fingerprints and fingerprint and fingerprint not in known_fingerprints:
            score += 0.25
            reasons.append("new_device_fingerprint")

        cookie_hash = event.get("session_cookie_hash")
        known_cookies = set((profile or {}).get("cookie_histogram", {}).keys())
        if known_cookies and cookie_hash and cookie_hash not in known_cookies:
            score += 0.2
            reasons.append("cookie_rotation")

        browser_dna = event.get("browser_dna")
        known_dna = set((profile or {}).get("browser_dna_histogram", {}).keys())
        if known_dna and browser_dna and browser_dna not in known_dna:
            score += 0.25
            reasons.append("browser_dna_drift")

        behavior_anomaly = float(event.get("behavior_anomaly_score") or 0.0)
        baseline_behavior = float((profile or {}).get("avg_behavior_anomaly_score") or 0.0)
        if behavior_anomaly >= max(0.68, baseline_behavior + 0.25):
            score += 0.25
            reasons.append("behavior_drift")

        behavior_velocity = float(event.get("behavior_velocity") or 0.0)
        baseline_velocity = float((profile or {}).get("avg_behavior_velocity") or 0.0)
        if behavior_velocity > max(3.0, baseline_velocity * 2.2):
            score += 0.1
            reasons.append("behavior_velocity_spike")

        failed_2fa_attempts = int(event.get("failed_2fa_attempts") or 0)
        if failed_2fa_attempts >= 3:
            score += 0.2
            reasons.append("repeated_2fa_failure")

        breach_event_types = {
            "data_export",
            "bulk_download",
            "token_exfil_attempt",
            "metadata_probe",
            "db_dump",
            "credential_stuffing",
            "mfa_bypass_attempt",
            "session_hijack",
        }
        sensitive_keywords = {
            "payroll",
            "salary",
            "secret",
            "customer",
            "pii",
            "credential",
            "token",
            "dump",
            "archive",
        }

        if event_type in breach_event_types:
            score += 0.35
            reasons.append("potential_data_breach")

        if any(keyword in resource_value for keyword in sensitive_keywords) and access_count >= 75:
            score += 0.3
            reasons.append("bulk_sensitive_access")

        if "exfil" in resource_value or "169.254.169.254" in resource_value:
            score += 0.2
            reasons.append("exfil_pattern")

        if {"high_sensitivity_access", "access_spike", "new_geo"}.issubset(set(reasons)):
            score += 0.1
            reasons.append("multi_signal_escalation")
        return min(score, 1.0), reasons

    async def score_event(self, normalized_event: dict, profile: dict | None, correlation_id: str) -> Alert:
        features = self._features(normalized_event, profile)
        isolation_raw = -float(self.iforest.decision_function(features)[0])
        isolation_score = min(1.0, max(0.0, isolation_raw + 0.5))

        heuristic_score, reasons = self._heuristic_score(normalized_event, profile)
        lstm_score = await self.lstm.score((profile or {}).get("sequence_window", []))
        gnn_score = await self.gnn.score(normalized_event["user_id"], normalized_event)

        weighted = (
            isolation_score * self.weights.isolation_forest
            + heuristic_score * self.weights.heuristic
            + lstm_score * self.weights.lstm
            + gnn_score * self.weights.gnn
        )
        risk_score = int(max(0, min(100, weighted * 100)))
        severity = severity_from_score(risk_score)

        anomaly = AnomalyScore(
            entity_id=normalized_event["user_id"],
            isolation_forest=isolation_score,
            heuristic_score=heuristic_score,
            lstm_score=lstm_score,
            gnn_score=gnn_score,
            risk_score=risk_score,
            severity=severity,
            reasons=reasons,
        )

        score_event = EventEnvelope(
            event_type="anomaly.scores",
            entity_id=anomaly.entity_id,
            correlation_id=correlation_id,
            payload=anomaly.model_dump(mode="json"),
        )
        await self.publisher.publish(Topics.ANOMALY_SCORES, score_event)

        alert = Alert(
            entity_id=anomaly.entity_id,
            risk_score=risk_score,
            severity=severity,
            model_scores={
                "isolation_forest": isolation_score,
                "heuristic": heuristic_score,
                "lstm": lstm_score,
                "gnn": gnn_score,
            },
            deviations={"reasons": reasons, "event": normalized_event},
        )
        envelope = EventEnvelope(
            event_type="alerts.generated",
            entity_id=alert.entity_id,
            correlation_id=correlation_id,
            payload=alert.model_dump(mode="json"),
        )
        await self.publisher.publish(Topics.ALERTS_GENERATED, envelope)
        return alert
