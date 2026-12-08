"""Pytest configuration and shared fixtures (no network access, mocked Gemini)."""

from __future__ import annotations

import os

import pytest

# Ensure a dummy key is set for tests without ever making real API calls
os.environ.setdefault("GEMINI_API_KEY", "test-dummy-key-do-not-use")


@pytest.fixture(autouse=True)
def _reset_env_and_rate_limiter(monkeypatch: pytest.MonkeyPatch):
    """Ensure every test has a dummy GEMINI_API_KEY and a clean rate limiter."""
    monkeypatch.setenv("GEMINI_API_KEY", "test-dummy-key-do-not-use")
    from app.main import _rate_limiter

    _rate_limiter._hits.clear()
    yield
    _rate_limiter._hits.clear()
