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
