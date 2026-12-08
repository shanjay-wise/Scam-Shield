"""Tests for app/heuristics.py: scam signal detection and false-positive checks."""

from __future__ import annotations

from app.heuristics import detect_signals


def test_detects_url_shortener_and_suspicious_tld_and_lookalike():
    msg = "Update SBI KYC at https://bit.ly/3xyz or http://sbi-kyc-update.xyz/login"
    signals = detect_signals(msg)
    assert "bit.ly" in signals["url_shorteners"]
    assert "sbi-kyc-update.xyz" in signals["suspicious_tlds"]
    assert any("sbi in sbi-kyc-update.xyz" == b for b in signals["lookalike_brands"])
    assert signals["heuristic_score"] >= 50


def test_detects_raw_ip_url():
    signals = detect_signals("Verify your bank account at http://192.168.10.55/verify")
    assert len(signals["raw_ip_urls"]) == 1
    assert signals["heuristic_score"] >= 30


def test_detects_otp_and_urgency():
    signals = detect_signals(
        "URGENT: Your account will be blocked within 24 hours. Share your OTP immediately."
    )
    assert signals["credential_asks"]
    assert signals["urgency_threats"]
    assert signals["heuristic_score"] >= 45


def test_detects_apk_and_remote_access():
    signals = detect_signals(
        "Please install AnyDesk and download support-update.apk to complete refund."
    )
    assert len(signals["remote_access_or_apk"]) >= 2
    assert signals["heuristic_score"] >= 45


def test_detects_hindi_and_hinglish_phrases():
    hindi_msg = "आपका खाता बंद हो जाएगा, तुरंत अपना ओटीपी और केवाईसी अपडेट भेजें।"
    hinglish_msg = "Aapka bijli cut ho jayega turant, inaam ke liye link dekhen."
    s_hi = detect_signals(hindi_msg)
    s_hg = detect_signals(hinglish_msg)
    assert s_hi["urgency_threats"]
    assert s_hi["credential_asks"]
    assert s_hg["urgency_threats"]
    assert s_hg["lure_patterns"]


def test_false_positive_genuine_bank_debit_alert():
    msg = (
        "Your A/c XX4321 is debited for Rs. 450.00 on 08-Dec-26 at Swiggy via UPI. "
        "If not done by you, call 1800-11-2211."
    )
    signals = detect_signals(msg)
    assert signals["heuristic_score"] < 30


def test_false_positive_normal_chat_message():
    msg = "Hey, are we still meeting at 6pm near Indiranagar metro?"
    signals = detect_signals(msg)
    assert signals["heuristic_score"] == 0


def test_false_positive_real_otp_sms_do_not_share():
    msg = "482910 is your OTP for logging into SBI NetBanking. Do not share this OTP with anyone."
    signals = detect_signals(msg)
    assert signals["heuristic_score"] < 30
