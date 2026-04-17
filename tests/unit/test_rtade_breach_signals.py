from services.rtade.service import RTADEService


def test_heuristic_score_flags_real_time_breach_signals() -> None:
    profile = {
        "avg_access_count": 20,
        "geo_histogram": {"Austin, US": 30},
        "fingerprint_histogram": {"trusted-fp": 15},
        "cookie_histogram": {"trusted-cookie": 15},
        "browser_dna_histogram": {"trusted-dna": 15},
        "avg_behavior_velocity": 1.2,
        "avg_behavior_anomaly_score": 0.2,
    }
    event = {
        "event_type": "bulk_download",
        "resource": "finance/payroll_2026_master.xlsx",
        "sensitivity": "high",
        "access_count": 2200,
        "geo": "Moscow, RU",
        "device_fingerprint": "new-fp",
        "session_cookie_hash": "new-cookie",
        "browser_dna": "new-dna",
        "behavior_velocity": 5.0,
        "behavior_anomaly_score": 0.9,
        "failed_2fa_attempts": 4,
    }

    score, reasons = RTADEService._heuristic_score(event, profile)

    assert score >= 0.95
    assert "potential_data_breach" in reasons
    assert "bulk_sensitive_access" in reasons
    assert "browser_dna_drift" in reasons
    assert "cookie_rotation" in reasons
    assert "repeated_2fa_failure" in reasons


def test_heuristic_score_keeps_low_noise_when_behavior_is_normal() -> None:
    profile = {
        "avg_access_count": 5,
        "geo_histogram": {"Austin, US": 10},
        "fingerprint_histogram": {"trusted-fp": 10},
        "cookie_histogram": {"trusted-cookie": 10},
        "browser_dna_histogram": {"trusted-dna": 10},
        "avg_behavior_velocity": 1.0,
        "avg_behavior_anomaly_score": 0.15,
    }
    event = {
        "event_type": "page_view",
        "resource": "/dashboard",
        "sensitivity": "low",
        "access_count": 3,
        "geo": "Austin, US",
        "device_fingerprint": "trusted-fp",
        "session_cookie_hash": "trusted-cookie",
        "browser_dna": "trusted-dna",
        "behavior_velocity": 1.0,
        "behavior_anomaly_score": 0.1,
        "failed_2fa_attempts": 0,
    }

    score, reasons = RTADEService._heuristic_score(event, profile)

    assert score <= 0.2
    assert reasons == []
