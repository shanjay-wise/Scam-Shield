"""Hybrid risk scoring combining Gemini model score and deterministic heuristics."""

from __future__ import annotations

from app.schemas import AnalyzeResponse, GeminiAnalysis, Language, Verdict

_DISCLAIMERS: dict[str, str] = {
    "en": (
        "AI analysis can be wrong. Never share your OTP, UPI PIN, CVV, or "
        "passwords with anyone. When unsure, call the national cybercrime "
        "helpline at 1930 or report at cybercrime.gov.in."
    ),
    "hi": (
        "AI विश्लेषण गलत भी हो सकता है। अपना OTP, UPI PIN, CVV या पासवर्ड "
        "कभी किसी के साथ साझा न करें। संदेह होने पर राष्ट्रीय साइबर क्राइम "
        "हेल्पलाइन 1930 पर कॉल करें या cybercrime.gov.in पर रिपोर्ट करें।"
    ),
}

_CONFIDENCE_NOTES: dict[str, str] = {
    "en": (
        "Automated pattern checks and AI assessment differed significantly on "
        "this message; please verify independently via official channels."
    ),
    "hi": (
        "इस संदेश पर स्वचालित पैटर्न जांच और AI आकलन में काफी अंतर है; कृपया "
        "आधिकारिक माध्यम से स्वयं पुष्टि करें।"
    ),
}


def combine(model_score: int, heuristic_score: int, signals: dict) -> int:
    """Compute final clamped 0-100 risk score with deterministic safety floors."""
    final = round(0.7 * model_score + 0.3 * heuristic_score)

    has_credential_ask = bool(signals.get("credential_asks"))
    has_link_or_urgency = bool(signals.get("urls") or signals.get("urgency_threats"))
    if has_credential_ask and has_link_or_urgency:
        final = max(final, 75)

    if signals.get("remote_access_or_apk"):
        final = max(final, 80)

    return max(0, min(100, int(final)))


def verdict_from_score(score: int) -> Verdict:
    """Map final risk score to verdict strictly in code."""
    if score <= 29:
        return "safe"
    if score <= 64:
        return "suspicious"
    return "likely_scam"


def build_analyze_response(
    *,
    analysis: GeminiAnalysis,
    heuristic_score: int,
    signals: dict,
    language: Language,
) -> AnalyzeResponse:
    """Combine Gemini output and heuristics into the final API response."""
    final_score = combine(analysis.model_risk_score, heuristic_score, signals)
    verdict = verdict_from_score(final_score)

    confidence_note: str | None = None
    if abs(analysis.model_risk_score - heuristic_score) > 40:
        confidence_note = _CONFIDENCE_NOTES[language]

    red_flags = [flag.strip()[:140] for flag in analysis.red_flags[:6] if flag.strip()]
    what_to_do = [step.strip() for step in analysis.what_to_do[:5] if step.strip()]
    family_warning = ""
    if verdict != "safe" and analysis.family_warning:
        family_warning = analysis.family_warning.strip()[:280]

    return AnalyzeResponse(
        risk_score=final_score,
        verdict=verdict,
        scam_type=analysis.scam_type,
        red_flags=red_flags,
        what_to_do=what_to_do,
        explanation=analysis.explanation.strip(),
        family_warning=family_warning,
        extracted_text=analysis.extracted_text.strip(),
        language=language,
        disclaimer=_DISCLAIMERS[language],
        confidence_note=confidence_note,
    )
