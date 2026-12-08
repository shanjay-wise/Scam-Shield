"""Integration tests for FastAPI routes in app/main.py."""

from __future__ import annotations

import httpx
import pytest

from app.main import app
from app.schemas import GeminiAnalysis, ScamType

TINY_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"


def _fake_analysis(extracted: str = "") -> GeminiAnalysis:
    return GeminiAnalysis(
        model_risk_score=85,
        scam_type=ScamType.PHISHING_LINK,
        red_flags=["Suspicious link"],
        what_to_do=["Do not click the link", "Call 1930"],
        explanation="This message contains a phishing link.",
        family_warning="Do not click this fake bank link.",
        extracted_text=extracted,
    )


async def test_health_and_security_headers():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/api/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok"}
    assert "default-src 'self'" in res.headers["content-security-policy"]
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["referrer-policy"] == "no-referrer"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["cache-control"] == "no-store"


async def test_analyze_text_happy_path(monkeypatch):
    async def _mock_gemini(**kwargs):
        return _fake_analysis()

    monkeypatch.setattr("app.main.analyze_with_gemini", _mock_gemini)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/analyze",
            data={"text": "Click http://sbi-kyc.xyz now", "language": "en"},
        )
    assert res.status_code == 200
    body = res.json()
    assert body["verdict"] == "likely_scam"
    assert body["risk_score"] >= 65
    assert "1930" in body["disclaimer"]


async def test_analyze_image_happy_path(monkeypatch):
    async def _mock_gemini(**kwargs):
        return _fake_analysis(extracted="Your KYC is expired. Click bit.ly/test")

    monkeypatch.setattr("app.main.analyze_with_gemini", _mock_gemini)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/analyze",
            data={"language": "en"},
            files={"image": ("screen.png", TINY_PNG, "image/png")},
        )
    assert res.status_code == 200
    body = res.json()
    assert "bit.ly/test" in body["extracted_text"]


async def test_analyze_no_input_returns_400():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post("/api/analyze", data={"language": "en"})
    assert res.status_code == 400
    assert "error" in res.json()


async def test_unhandled_error_never_leaks_stack_trace(monkeypatch):
    async def _boom(**kwargs):
        raise RuntimeError("secret internal failure details")

    monkeypatch.setattr("app.main.analyze_with_gemini", _boom)

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/analyze",
            data={"text": "hello world", "language": "en"},
        )
    assert res.status_code == 500
    assert res.json() == {"error": "Something went wrong. Please try again."}
    assert "secret internal failure" not in res.text
    assert "Traceback" not in res.text


async def test_static_index_served_at_root():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/")
    assert res.status_code == 200
    assert "Scam Shield" in res.text
