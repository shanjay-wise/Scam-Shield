"""Pydantic v2 schemas for Gemini structured output and API responses."""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class ScamType(str, Enum):
    PHISHING_LINK = "phishing_link"
    FAKE_KYC = "fake_kyc"
    LOTTERY_PRIZE = "lottery_prize"
    JOB_OFFER = "job_offer"
    INVESTMENT_FRAUD = "investment_fraud"
    UPI_COLLECT_REQUEST = "upi_collect_request"
    IMPERSONATION = "impersonation"
    TECH_SUPPORT = "tech_support"
    LOAN_FRAUD = "loan_fraud"
    DELIVERY_SCAM = "delivery_scam"
    OTHER = "other"
    NOT_A_SCAM = "not_a_scam"


class GeminiAnalysis(BaseModel):
    """Structured output schema returned by the Gemini model."""

    model_risk_score: int = Field(
        ge=0,
        le=100,
        description=(
            "Integer scam risk score from 0 (definitely safe) to 100 "
            "(definitely a scam)."
        ),
    )
    scam_type: ScamType = Field(
        description=(
            "Primary category of scam detected, or 'not_a_scam' if the message "
            "is benign or legitimate."
        ),
    )
    red_flags: list[str] = Field(
        default_factory=list,
        max_length=6,
        description=(
            "Up to 6 concise red flags observed in the message or screenshot, "
            "each under 140 characters, in the requested response language."
        ),
    )
    what_to_do: list[str] = Field(
        default_factory=list,
        max_length=5,
        description=(
            "Up to 5 short, imperative, practical next steps tailored for "
            "users in India, in the requested response language."
        ),
    )
    explanation: str = Field(
        description=(
            "One short plain-language sentence explaining why the message is "
            "safe, suspicious, or a scam, in the requested response language."
        ),
    )
    family_warning: str = Field(
        default="",
        max_length=280,
        description=(
            "A short ready-to-forward warning message for family members "
            "(max 280 characters) in the requested language; return an empty "
            "string if scam_type is 'not_a_scam'."
        ),
    )
    extracted_text: str = Field(
        default="",
        description=(
            "All readable text transcribed from an uploaded screenshot image; "
            "return an empty string when only text input was provided."
        ),
    )


Verdict = Literal["safe", "suspicious", "likely_scam"]
Language = Literal["en", "hi"]


class AnalyzeResponse(BaseModel):
    """Final response returned by POST /api/analyze."""

    risk_score: int = Field(ge=0, le=100)
    verdict: Verdict
    scam_type: ScamType
    red_flags: list[str]
    what_to_do: list[str]
    explanation: str
    family_warning: str
    extracted_text: str
    language: Language
    disclaimer: str
    confidence_note: str | None = None


class HealthResponse(BaseModel):
    """Response for GET /api/health."""

    status: Literal["ok"] = "ok"


class ErrorResponse(BaseModel):
    """Standard error payload."""

    error: str
