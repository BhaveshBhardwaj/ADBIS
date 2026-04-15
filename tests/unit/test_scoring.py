from shared.lib.adbis_shared.scoring import severity_from_score


def test_severity_mapping_edges() -> None:
    assert severity_from_score(0) == "INFO"
    assert severity_from_score(20) == "INFO"
    assert severity_from_score(21) == "LOW"
    assert severity_from_score(60) == "MEDIUM"
    assert severity_from_score(61) == "HIGH"
    assert severity_from_score(100) == "CRITICAL"
