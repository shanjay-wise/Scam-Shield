"""Input validation, bounded upload reading, rate limiting, and security headers."""

from __future__ import annotations

import math
import re
import time
from collections import deque
from typing import Callable

from fastapi import Request, UploadFile
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

SUPPORTED_LANGUAGES = {"en", "hi"}

# ASCII control characters excluding tab (\x09), LF (\x0a), CR (\x0d).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"
_WEBP_RIFF = b"RIFF"
_WEBP_TAG = b"WEBP"

_CSP_HEADER = (
    "default-src 'self'; "
    "img-src 'self' data: blob:; "
    "style-src 'self'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)


class AppHTTPException(Exception):
    """Controlled HTTP error rendered as {"error": "<safe message>"}."""

    def __init__(self, status_code: int, message: str, headers: dict[str, str] | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.headers = headers or {}


def validate_language(language: str | None) -> str:
    """Validate and normalize the requested response language."""
    if language is None or language == "":
        return "en"
    normalized = language.strip().lower()
    if normalized not in SUPPORTED_LANGUAGES:
        raise AppHTTPException(422, "Language must be 'en' or 'hi'.")
    return normalized


def sanitize_text(text: str | None, max_chars: int) -> str:
    """Strip whitespace, collapse null/control chars, and enforce max length."""
    if text is None:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", text).strip()
    if len(cleaned) > max_chars:
        raise AppHTTPException(
            422,
            f"Message text exceeds the maximum length of {max_chars} characters.",
        )
    return cleaned


def detect_image_mime(data: bytes) -> str | None:
    """Verify image format strictly by magic bytes (PNG, JPEG, WEBP)."""
    if data.startswith(_PNG_MAGIC):
        return "image/png"
    if data.startswith(_JPEG_MAGIC):
        return "image/jpeg"
    if len(data) >= 12 and data[:4] == _WEBP_RIFF and data[8:12] == _WEBP_TAG:
        return "image/webp"
    return None


async def read_and_validate_image(
    upload: UploadFile | None, max_bytes: int
) -> tuple[bytes, str] | None:
    """Read an uploaded image in a bounded way and verify its magic bytes."""
    if upload is None:
        return None

    chunks: list[bytes] = []
    total = 0
    chunk_size = 64 * 1024  # 64 KiB

    while True:
        remaining = (max_bytes + 1) - total
        to_read = min(chunk_size, remaining)
        chunk = await upload.read(to_read)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise AppHTTPException(
                413,
                f"Image exceeds the maximum allowed size of {max_bytes // (1024 * 1024)} MB.",
            )

    data = b"".join(chunks)
    if not data:
        raise AppHTTPException(400, "Uploaded image file is empty.")

    mime_type = detect_image_mime(data)
    if mime_type is None:
        raise AppHTTPException(
            415,
            "Unsupported image format. Please upload a PNG, JPEG, or WEBP image.",
        )

    return data, mime_type


def get_client_ip(request: Request) -> str:
    """Extract client IP, preferring the first entry in X-Forwarded-For."""
    xff = request.headers.get("x-forwarded-for")
    if xff:
        first_ip = xff.split(",")[0].strip()
        if first_ip:
            return first_ip
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class SlidingWindowRateLimiter:
    """In-memory per-IP sliding-window rate limiter with stale-entry cleanup."""

    def __init__(self, window_seconds: int = 60, max_Tracked_ips: int = 10000):
        self.window_seconds = window_seconds
        self._max_tracked_ips = max_Tracked_ips
        self._hits: dict[str, deque[float]] = {}
        self._last_cleanup = time.monotonic()

    def check(self, client_ip: str, limit: int) -> tuple[bool, int]:
        """Record a hit if under limit. Returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds

        if now - self._last_cleanup >= self.window_seconds or len(self._hits) > self._max_tracked_ips:
            self._cleanup(cutoff)
            self._last_cleanup = now

        timestamps = self._hits.get(client_ip)
        if timestamps is None:
            timestamps = deque()
            self._hits[client_ip] = timestamps

        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()

        if len(timestamps) >= limit:
            oldest = timestamps[0]
            retry_after = max(1, math.ceil(self.window_seconds - (now - oldest)))
            return False, retry_after

        timestamps.append(now)
        return True, 0

    def _cleanup(self, cutoff: float) -> None:
        stale_ips = []
        for ip, timestamps in self._hits.items():
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()
            if not timestamps:
                stale_ips.append(ip)
        for ip in stale_ips:
            del self._hits[ip]


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach strict security and cache-control headers to every HTTP response."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = _CSP_HEADER
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["X-Frame-Options"] = "DENY"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        elif "Cache-Control" not in response.headers:
            response.headers["Cache-Control"] = "public, max-age=3600"
        return response


def error_json_response(
    status_code: int, message: str, headers: dict[str, str] | None = None
) -> JSONResponse:
    """Build a uniform JSON error response."""
    return JSONResponse(
        status_code=status_code,
        content={"error": message},
        headers=headers,
    )
