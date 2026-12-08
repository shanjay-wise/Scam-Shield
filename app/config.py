"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    """Runtime settings for Scam Shield.

    Note: GEMINI_API_KEY is optional at import time so tests and health checks
    can import the app without credentials; it is required when calling Gemini.
    """

    gemini_api_key: str
    gemini_model: str
    gemini_fallback_model: str
    max_text_chars: int
    max_image_bytes: int
    rate_limit_per_minute: int
    gemini_timeout_seconds: int
    port: int


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
        return value if value > 0 else default
    except ValueError:
        return default


def get_settings() -> Settings:
    """Read current settings from environment variables."""
    return Settings(
        gemini_api_key=os.environ.get("GEMINI_API_KEY", "").strip(),
        gemini_model=os.environ.get("GEMINI_MODEL", "gemini-3.7-flash").strip()
        or "gemini-3.7-flash",
        gemini_fallback_model=os.environ.get(
            "GEMINI_FALLBACK_MODEL", "gemini-3.6-flash"
        ).strip()
        or "gemini-3.6-flash",
        max_text_chars=_int_env("MAX_TEXT_CHARS", 3000),
        max_image_bytes=_int_env("MAX_IMAGE_BYTES", 4194304),
        rate_limit_per_minute=_int_env("RATE_LIMIT_PER_MINUTE", 10),
        gemini_timeout_seconds=_int_env("GEMINI_TIMEOUT_SECONDS", 30),
        port=_int_env("PORT", 8080),
    )
