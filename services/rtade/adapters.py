from __future__ import annotations


class LSTMAdapter:
    """Contract-complete mock adapter for future LSTM integration."""

    async def score(self, sequence: list[str]) -> float:
        if not sequence:
            return 0.1
        unique = len(set(sequence))
        return min(1.0, max(0.1, unique / 20.0))


class GNNAdapter:
    """Contract-complete mock adapter for future GNN integration."""

    async def score(self, entity_id: str, context: dict) -> float:
        if context.get("lateral_movement_flag"):
            return 0.8
        if entity_id.startswith("svc_"):
            return 0.35
        return 0.2
