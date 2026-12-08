"""Async Gemini Developer API client with structured output, fallback, and retry."""

from __future__ import annotations

import asyncio
from typing import Any

from google import genai
from google.genai import errors as genai_errors
from google.genai import types
from pydantic import ValidationError

from app.config import Settings
from app.prompts import build_system_instruction, build_user_prompt
from app.schemas import GeminiAnalysis, ScamType
from app.security import AppHTTPException


def _is_model_unavailable_error(exc: genai_errors.APIError) -> bool:
    code = getattr(exc, "code", None)
    msg = str(exc).lower()
    if code in (404, 503):
        return True
    return any(
        token in msg
        for token in ("not found", "unavailable", "not supported", "model_not_found")
    )


def _is_rate_limit_error(exc: genai_errors.APIError) -> bool:
    code = getattr(exc, "code", None)
    msg = str(exc).lower()
    return code == 429 or "resource_exhausted" in msg or "rate limit" in msg or "quota" in msg


def _build_contents(
    prompt_text: str,
    image_bytes: bytes | None,
    image_mime: str | None,
) -> list[Any]:
    contents: list[Any] = [prompt_text]
    if image_bytes and image_mime:
        contents.append(types.Part.from_bytes(data=image_bytes, mime_type=image_mime))
    return contents


def _parse_response(response: Any) -> GeminiAnalysis:
    parsed = getattr(response, "parsed", None)
    if isinstance(parsed, GeminiAnalysis):
        return parsed
    raw_text = getattr(response, "text", None)
    if not raw_text or not str(raw_text).strip():
        raise ValueError("Empty response from Gemini")
    return GeminiAnalysis.model_validate_json(str(raw_text).strip())


async def _call_model_with_retry(
    client: genai.Client,
    model_name: str,
    contents: list[Any],
    config: types.GenerateContentConfig,
) -> GeminiAnalysis:
    last_parse_err: Exception | None = None
    for _ in range(2):  # initial attempt + 1 retry on JSON/empty failure
        response = await client.aio.models.generate_content(
            model=model_name,
            contents=contents,
            config=config,
        )
        try:
            return _parse_response(response)
        except (ValueError, ValidationError) as err:
            last_parse_err = err
            continue
    raise AppHTTPException(
        502,
        "Unable to analyze this content right now. Please try again.",
    ) from last_parse_err


async def analyze_with_gemini(
    *,
    settings: Settings,
    sanitized_text: str,
    image_bytes: bytes | None,
    image_mime: str | None,
    language: str,
    signals: dict,
) -> GeminiAnalysis:
    """Analyze text and/or image using Gemini structured JSON output."""
    if not settings.gemini_api_key:
        raise AppHTTPException(503, "Analysis service is not configured.")

    timeout_ms = settings.gemini_timeout_seconds * 1000
    client = genai.Client(
        api_key=settings.gemini_api_key,
        http_options=types.HttpOptions(timeout=timeout_ms),
    )

    system_instruction = build_system_instruction(language)
    prompt_text = build_user_prompt(
        sanitized_text=sanitized_text,
        signals=signals,
        has_image=image_bytes is not None,
    )
    contents = _build_contents(prompt_text, image_bytes, image_mime)
    config = types.GenerateContentConfig(
        system_instruction=system_instruction,
        response_mime_type="application/json",
        response_schema=GeminiAnalysis,
    )

    models_to_try = [settings.gemini_model]
    if (
        settings.gemini_fallback_model
        and settings.gemini_fallback_model != settings.gemini_model
    ):
        models_to_try.append(settings.gemini_fallback_model)

    for idx, model_name in enumerate(models_to_try):
        try:
            result = await _call_model_with_retry(client, model_name, contents, config)
            if result.scam_type == ScamType.NOT_A_SCAM:
                result.family_warning = ""
            if image_bytes is None:
                result.extracted_text = ""
            return result
        except genai_errors.APIError as exc:
            if _is_rate_limit_error(exc):
                raise AppHTTPException(
                    503, "Service is busy, try again in a minute"
                ) from exc
            if idx == 0 and len(models_to_try) > 1 and _is_model_unavailable_error(exc):
                continue
            raise AppHTTPException(
                502,
                "Unable to analyze this content right now. Please try again.",
            ) from exc
        except (asyncio.TimeoutError, TimeoutError) as exc:
            raise AppHTTPException(
                504,
                "Analysis timed out. Please try again.",
            ) from exc

    raise AppHTTPException(
        502,
        "Unable to analyze this content right now. Please try again.",
    )
