"""FastAPI application entry point for Scam Shield."""

from __future__ import annotations

import logging
import mimetypes
import time
import uuid
from pathlib import Path
from typing import cast

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.gzip import GZipMiddleware

mimetypes.add_type("application/manifest+json", ".webmanifest")

from app.config import get_settings
from app.gemini_service import analyze_with_gemini
from app.heuristics import detect_signals
from app.schemas import AnalyzeResponse, HealthResponse, Language
from app.scoring import build_analyze_response
from app.security import (
    AppHTTPException,
    SecurityHeadersMiddleware,
    SlidingWindowRateLimiter,
    error_json_response,
    get_client_ip,
    read_and_validate_image,
    sanitize_text,
    validate_language,
)

logger = logging.getLogger("scam_shield")
if not logger.handlers:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="Scam Shield", docs_url=None, redoc_url=None)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(GZipMiddleware, minimum_size=500)

_rate_limiter = SlidingWindowRateLimiter(window_seconds=60)


@app.exception_handler(AppHTTPException)
async def app_http_exception_handler(
    request: Request, exc: AppHTTPException
) -> JSONResponse:
    return error_json_response(exc.status_code, exc.message, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    return error_json_response(422, "Invalid request parameters.")


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(
    request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    if exc.status_code == 404:
        return error_json_response(404, "Not found.")
    return error_json_response(exc.status_code, "Request could not be processed.")


@app.exception_handler(Exception)
async def unhandled_exception_handler(
    request: Request, exc: Exception
) -> JSONResponse:
    logger.error("Unhandled error path=%s type=%s", request.url.path, type(exc).__name__)
    return error_json_response(500, "Something went wrong. Please try again.")


@app.get("/api/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    """Liveness check endpoint."""
    return HealthResponse(status="ok")


@app.post("/api/analyze", response_model=AnalyzeResponse)
async def analyze(
    request: Request,
    text: str | None = Form(default=None),
    image: UploadFile | None = File(default=None),
    language: str = Form(default="en"),
) -> AnalyzeResponse:
    """Analyze a suspicious message and/or screenshot for scam indicators."""
    request_id = uuid.uuid4().hex[:12]
    start = time.monotonic()
    settings = get_settings()
    verdict_for_log = "error"
    status_for_log = 500

    try:
        client_ip = get_client_ip(request)
        allowed, retry_after = _rate_limiter.check(
            client_ip, settings.rate_limit_per_minute
        )
        if not allowed:
            status_for_log = 429
            raise AppHTTPException(
                429,
                "Too many requests. Please try again later.",
                headers={"Retry-After": str(retry_after)},
            )

        lang = cast(Language, validate_language(language))
        cleaned_text = sanitize_text(text, settings.max_text_chars)
        image_result = await read_and_validate_image(image, settings.max_image_bytes)

        if not cleaned_text and image_result is None:
            status_for_log = 400
            raise AppHTTPException(
                400, "Please provide a message text or a screenshot image to analyze."
            )

        image_bytes, image_mime = image_result if image_result else (None, None)

        signals = detect_signals(cleaned_text)
        analysis = await analyze_with_gemini(
            settings=settings,
            sanitized_text=cleaned_text,
            image_bytes=image_bytes,
            image_mime=image_mime,
            language=lang,
            signals=signals,
        )

        # If Gemini extracted text from a screenshot, also run heuristics on it
        combined_text = "\n".join(
            part for part in (cleaned_text, analysis.extracted_text) if part
        )
        final_signals = detect_signals(combined_text) if analysis.extracted_text else signals

        result = build_analyze_response(
            analysis=analysis,
            heuristic_score=final_signals["heuristic_score"],
            signals=final_signals,
            language=lang,
        )
        verdict_for_log = result.verdict
        status_for_log = 200
        return result
    except AppHTTPException as exc:
        status_for_log = exc.status_code
        raise
    finally:
        latency_ms = round((time.monotonic() - start) * 1000, 1)
        logger.info(
            "request_id=%s status=%s latency_ms=%s verdict=%s",
            request_id,
            status_for_log,
            latency_ms,
            verdict_for_log,
        )


if STATIC_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")
