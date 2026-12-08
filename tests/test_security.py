"""Tests for app/security.py: validation, magic bytes, rate limiting, and headers."""

from __future__ import annotations

import io
import time

import pytest
from starlette.datastructures import Headers, UploadFile
from starlette.requests import Request

from app.security import (
    AppHTTPException,
    SlidingWindowRateLimiter,
    detect_image_mime,
    get_client_ip,
    read_and_validate_image,
    sanitize_text,
    validate_language,
)

TINY_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
TINY_JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
TINY_WEBP = b"RIFF\x18\x00\x00\x00WEBPVP8 \x0c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"


def test_magic_bytes_valid_formats():
    assert detect_image_mime(TINY_PNG) == "image/png"
    assert detect_image_mime(TINY_JPEG) == "image/jpeg"
    assert detect_image_mime(TINY_WEBP) == "image/webp"


def test_magic_bytes_exe_renamed_to_png_fails():
    fake_png = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff"
    assert detect_image_mime(fake_png) is None


async def test_upload_wrong_content_type_but_valid_bytes_passes():
    upload = UploadFile(
        filename="photo.bin",
        file=io.BytesIO(TINY_PNG),
        headers=Headers({"content-type": "application/octet-stream"}),
    )
    data, mime = await read_and_validate_image(upload, max_bytes=1024 * 1024)
    assert mime == "image/png"
    assert data == TINY_PNG


async def test_upload_exe_renamed_to_png_raises_415():
    upload = UploadFile(
        filename="malware.png",
        file=io.BytesIO(b"MZ\x90\x00\x03\x00\x00\x00"),
        headers=Headers({"content-type": "image/png"}),
    )
    with pytest.raises(AppHTTPException) as exc:
        await read_and_validate_image(upload, max_bytes=1024 * 1024)
    assert exc.value.status_code == 415


async def test_upload_oversize_image_raises_413():
    oversized = TINY_PNG + (b"x" * 200)
    upload = UploadFile(filename="big.png", file=io.BytesIO(oversized))
    with pytest.raises(AppHTTPException) as exc:
        await read_and_validate_image(upload, max_bytes=100)
    assert exc.value.status_code == 413


async def test_upload_empty_image_raises_400():
    upload = UploadFile(filename="empty.png", file=io.BytesIO(b""))
    with pytest.raises(AppHTTPException) as exc:
        await read_and_validate_image(upload, max_bytes=1024)
    assert exc.value.status_code == 400


def test_sanitize_text_strips_and_collapses_control_chars():
    raw = "  Hello\x00\x07\x1fWorld \nTest  "
    assert sanitize_text(raw, max_chars=100) == "Hello World \nTest"


def test_sanitize_text_oversize_raises_422():
    with pytest.raises(AppHTTPException) as exc:
        sanitize_text("a" * 11, max_chars=10)
    assert exc.value.status_code == 422


def test_validate_language():
    assert validate_language(None) == "en"
    assert validate_language("") == "en"
    assert validate_language("EN") == "en"
    assert validate_language("hi") == "hi"
    with pytest.raises(AppHTTPException) as exc:
        validate_language("fr")
    assert exc.value.status_code == 422


def test_rate_limiter_allows_n_then_429_and_expires_and_cleans_up(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    limiter = SlidingWindowRateLimiter(window_seconds=60)
    assert limiter.check("1.2.3.4", limit=2) == (True, 0)
    assert limiter.check("1.2.3.4", limit=2) == (True, 0)
    allowed, retry_after = limiter.check("1.2.3.4", limit=2)
    assert allowed is False
    assert retry_after >= 1

    # Advance past window; stale entries for another IP should be cleaned up
    limiter.check("5.6.7.8", limit=2)
    now[0] += 61.0
    assert limiter.check("1.2.3.4", limit=2) == (True, 0)
    assert "5.6.7.8" not in limiter._hits


def test_get_client_ip_prefers_first_x_forwarded_for():
    scope = {
        "type": "http",
        "headers": [(b"x-forwarded-for", b"203.0.113.9, 10.0.0.1")],
        "client": ("127.0.0.1", 12345),
    }
    req = Request(scope)
    assert get_client_ip(req) == "203.0.113.9"
