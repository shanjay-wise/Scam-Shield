"""Tests for app/scoring.py: weighting, floors, clamping, boundaries, confidence_note."""

from __future__ import annotations

from app.schemas import GeminiAnalysis, ScamType
from app.scoring import build_analyze_response, combine, verdict_from_score


def test_combine_weighting_and_clamping():
    assert combine(80, 40, {}) == 68  # round(56 + 12)
    assert combine(120, 120, {}) == 100
    assert combine(-10, -10, {}) == 0


def test_combine_floor_credential_plus_link_or_urgency():
    score = combine(
        20,
        20,
        {"credential_asks": ["OTP"], "urls": ["http://example.com"], "urgency_threats": []},
    )
    assert score >= 75

    score2 = combine(
        10,
        10,
        {"credential_asks": ["UPI PIN"], "urls": [], "urgency_threats": ["immediately"]},
    )
    assert score2 >= 75


def test_combine_floor_remote_access_or_apk():
    score = combine(10, 20, {"remote_access_or_apk": ["AnyDesk"]})
    assert score >= 80


def test_verdict_thresholds_exact_boundaries():
    assert verdict_from_score(0) == "safe"
    assert verdict_from_score(29) == "safe"
    assert verdict_from_score(30) == "suspicious"
    assert verdict_from_score(64) == "suspicious"
    assert verdict_from_score(65) == "likely_scam"
    assert verdict_from_score(100) == "likely_scam"


def test_confidence_note_on_large_disagreement():
    analysis = GeminiAnalysis(
        model_risk_score=85,
        scam_type=ScamType.PHISHING_LINK,
        red_flags=["Suspicious link"],
        what_to_do=["Do not click"],
        explanation="Looks like phishing.",
        family_warning="Watch out for this scam.",
        extracted_text="",
    )
    resp = build_analyze_response(
        analysis=analysis,
        heuristic_score=10,
        signals={},
        language="en",
    )
    assert resp.confidence_note is not None
    assert "differed significantly" in resp.confidence_note

    resp_no_diff = build_analyze_response(
        analysis=analysis,
        heuristic_score=60,
        signals={},
        language="en",
    )
    assert resp_no_diff.confidence_note is None
