from __future__ import annotations

SEVERITY_MAP = {
    range(0, 21): "INFO",
    range(21, 41): "LOW",
    range(41, 61): "MEDIUM",
    range(61, 81): "HIGH",
    range(81, 101): "CRITICAL",
}


def severity_from_score(score: int) -> str:
    score = max(0, min(score, 100))
    for bucket, label in SEVERITY_MAP.items():
        if score in bucket:
            return label
    return "INFO"
