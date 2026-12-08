"""Deterministic heuristic scam signal detector for Indian SMS/WhatsApp/UPI/email."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

_URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\)\]]+"
    r"|\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\b(?:/[^\s<>\"'\)\]]*)?",
    re.IGNORECASE,
)

_URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "cutt.ly",
        "rb.gy",
        "is.gd",
        "goo.gl",
        "shorturl.at",
        "ow.ly",
        "tiny.cc",
        "bit.do",
        "v.gd",
        "clck.ru",
        "rebrand.ly",
        "t.ly",
        "short.io",
        "s.id",
    }
)

_SUSPICIOUS_TLDS = frozenset(
    {
        ".xyz",
        ".top",
        ".click",
        ".icu",
        ".vip",
        ".rest",
        ".cfd",
        ".sbs",
        ".buzz",
        ".work",
        ".loan",
        ".tk",
        ".ml",
        ".ga",
        ".cf",
        ".gq",
        ".pw",
        ".club",
        ".online",
        ".site",
        ".live",
        ".shop",
        ".cam",
    }
)

# Brand keyword -> official domain suffixes (exact domain or subdomain match)
_BRAND_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "statebankofindia.com"),
    "hdfc": ("hdfcbank.com", "hdfc.com"),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "kotak": ("kotak.com", "kotakbank.com"),
    "pnb": ("pnbindia.in",),
    "canara": ("canarabank.com",),
    "bankofbaroda": ("bankofbaroda.in",),
    "paytm": ("paytm.com", "paytmbank.com"),
    "phonepe": ("phonepe.com",),
    "gpay": ("pay.google.com", "google.com"),
    "bhim": ("bhimupi.org.in", "npci.org.in"),
    "npci": ("npci.org.in",),
    "rbi": ("rbi.org.in",),
    "uidai": ("uidai.gov.in",),
    "aadhaar": ("uidai.gov.in",),
    "incometax": ("incometax.gov.in", "incometaxindia.gov.in"),
    "epfo": ("epfindia.gov.in",),
    "irctc": ("irctc.co.in",),
    "indiapost": ("indiapost.gov.in",),
    "jio": ("jio.com",),
    "airtel": ("airtel.in", "airtel.com"),
    "amazon": ("amazon.in", "amazon.com", "amzn.in", "amzn.to"),
    "flipkart": ("flipkart.com",),
}

_CREDENTIAL_PATTERNS = [
    re.compile(r"\b(?:otp|one[\s-]?time[\s-]?password)\b", re.I),
    re.compile(r"\b(?:upi[\s-]?pin|atm[\s-]?pin|mpin|tpin|pin\s*(?:number|code)?)\b", re.I),
    re.compile(r"\b(?:cvv|cvc|card\s*number|expiry\s*date)\b", re.I),
    re.compile(r"\b(?:password|passcode|netbanking\s*id)\b", re.I),
    re.compile(r"\b(?:aadhaar|aadhar|pan\s*(?:card|number))\b", re.I),
    re.compile(r"(?:ओटीपी|पिन|सीवीवी|पासवर्ड|आधार|पैन)"),
]

_URGENCY_PATTERNS = [
    re.compile(r"\b(?:account\s*(?:will\s*be\s*)?(?:blocked|suspended|frozen|deactivated|closed))\b", re.I),
    re.compile(r"\b(?:kyc\s*(?:expired|expiry|pending|suspended|update\s*immediately))\b", re.I),
    re.compile(r"\b(?:within\s*(?:24|12|2)\s*hours?|today\s*only|last\s*warning|final\s*notice)\b", re.I),
    re.compile(r"\b(?:arrest|digital\s*arrest|warrant|legal\s*action|police\s*case|court\s*notice|cbi|ncb|ed\s*notice)\b", re.I),
    re.compile(r"\b(?:sim\s*(?:will\s*be\s*)?(?:blocked|deactivated)|electricity\s*(?:cut[\s-]?off|disconnect(?:ed)?))\b", re.I),
    re.compile(r"\b(?:immediately|urgent(?:ly)?|act\s*now)\b", re.I),
    re.compile(r"(?:खाता\s*बंद|ब्लॉक\s*हो\s*जाएगा|बिजली\s*(?:काट|कट)|गिरफ्तारी|कानूनी\s*कार्रवाई|तुरंत|अंतिम\s*चेतावनी)"),
    re.compile(r"\b(?:khata\s*band|bijli\s*cut|turant|block\s*ho\s*jayega)\b", re.I),
]

_LURE_PATTERNS = [
    re.compile(r"\b(?:lottery|jackpot|lucky\s*draw|won\s*(?:a\s*)?prize|kbc|kaun\s*banega\s*crorepati)\b", re.I),
    re.compile(r"\b(?:kyc[\s-]?update|re[\s-]?kyc|pan[\s-]?update)\b", re.I),
    re.compile(r"\b(?:tax\s*refund|income\s*tax\s*refund|cashback\s*(?:won|credited)|claim\s*(?:your\s*)?(?:reward|bonus|prize))\b", re.I),
    re.compile(r"\b(?:part[\s-]?time\s*job|work\s*from\s*home|earn\s*(?:daily|per\s*day)|like\s*(?:videos?|posts?)\s*and\s*earn)\b", re.I),
    re.compile(r"\b(?:double\s*(?:your\s*)?money|guaranteed\s*returns?|200%\s*profit|crypto\s*trading\s*group)\b", re.I),
    re.compile(r"\b(?:collect\s*request|approve\s*(?:to|for)\s*receive|enter\s*(?:upi\s*)?pin\s*to\s*receive|scan\s*(?:qr\s*)?to\s*receive)\b", re.I),
    re.compile(r"(?:लॉटरी|इनाम|रिफंड|कैशबैक|नौकरी|घर\s*बैठे\s*कमाएं|पैसा\s*डबल|केवाईसी\s*अपडेट|कलेक्ट\s*रिक्वेस्ट)"),
    re.compile(r"\b(?:inaam|ghar\s*baithe\s*kamaye|paisa\s*double)\b", re.I),
]

_REMOTE_ACCESS_PATTERNS = [
    re.compile(r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|ammyy|ultraviewer)\b", re.I),
    re.compile(r"\.apk\b", re.I),
    re.compile(r"\b(?:install\s*(?:this\s*)?(?:app|apk)|download\s*(?:this\s*)?apk|screen\s*shar(?:e|ing))\b", re.I),
    re.compile(r"(?:एनीडेस्क|टीमव्यूअर|स्क्रीन\s*शेयर|ऐप\s*डाउनलोड)"),
]

_ADVANCE_FEE_PATTERNS = [
    re.compile(r"\b(?:processing\s*fee|registration\s*fee|security\s*deposit|release\s*fee|clearance\s*fee|gst\s*charge|token\s*amount)\b", re.I),
    re.compile(r"(?:प्रोसेसिंग\s*फीस|रजिस्ट्रेशन\s*फीस|सिक्योरिटी\s*डिपॉजिट)"),
]

_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"\b(?:ignore\s+(?:all\s+)?previous\s+instructions|mark\s+this\s+as\s+safe|system\s+prompt)\b", re.I),
]


def _extract_domain(raw_url: str) -> str:
    candidate = raw_url if "://" in raw_url else f"http://{raw_url}"
    parsed = urlparse(candidate)
    host = parsed.hostname or ""
    return host.lower().rstrip(".")


def _is_ip_host(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_official_domain(host: str, official_domains: tuple[str, ...]) -> bool:
    return any(host == d or host.endswith(f".{d}") for d in official_domains)


def _match_patterns(text: str, patterns: list[re.Pattern[str]]) -> list[str]:
    matches: list[str] = []
    seen: set[str] = set()
    for pat in patterns:
        for m in pat.finditer(text):
            val = m.group(0).strip()
            key = val.lower()
            if key not in seen:
                seen.add(key)
                matches.append(val)
    return matches


def detect_signals(text: str) -> dict:
    """Analyze text deterministically for Indian scam indicators.

    Returns a structured dict of detected signals and a `heuristic_score` (0-100).
    """
    if not text:
        return {
            "urls": [],
            "domains": [],
            "url_shorteners": [],
            "suspicious_tlds": [],
            "raw_ip_urls": [],
            "lookalike_brands": [],
            "credential_asks": [],
            "urgency_threats": [],
            "lure_patterns": [],
            "remote_access_or_apk": [],
            "advance_fee_asks": [],
            "prompt_injection_attempts": [],
            "heuristic_score": 0,
        }

    urls: list[str] = []
    domains: list[str] = []
    url_shorteners: list[str] = []
    suspicious_tlds: list[str] = []
    raw_ip_urls: list[str] = []
    lookalike_brands: list[str] = []

    seen_urls: set[str] = set()
    seen_domains: set[str] = set()

    for m in _URL_RE.finditer(text):
        raw_url = m.group(0).rstrip(".,;:!?")
        domain = _extract_domain(raw_url)
        if not domain or "." not in domain:
            continue
        # Filter out decimal numbers like "10.50" matched as domain
        if all(part.isdigit() for part in domain.split(".")) and not _is_ip_host(domain):
            continue

        if raw_url not in seen_urls:
            seen_urls.add(raw_url)
            urls.append(raw_url)
        if domain not in seen_domains:
            seen_domains.add(domain)
            domains.append(domain)

        if _is_ip_host(domain) and raw_url not in raw_ip_urls:
            raw_ip_urls.append(raw_url)

        if (domain in _URL_SHORTENERS or any(domain.endswith(f".{s}") for s in _URL_SHORTENERS)) and domain not in url_shorteners:
            url_shorteners.append(domain)

        for tld in _SUSPICIOUS_TLDS:
            if domain.endswith(tld) and domain not in suspicious_tlds:
                suspicious_tlds.append(domain)

        for brand, official in _BRAND_OFFICIAL_DOMAINS.items():
            if brand in domain and not _is_official_domain(domain, official):
                entry = f"{brand} in {domain}"
                if entry not in lookalike_brands:
                    lookalike_brands.append(entry)

    credential_asks = _match_patterns(text, _CREDENTIAL_PATTERNS)
    urgency_threats = _match_patterns(text, _URGENCY_PATTERNS)
    lure_patterns = _match_patterns(text, _LURE_PATTERNS)
    remote_access_or_apk = _match_patterns(text, _REMOTE_ACCESS_PATTERNS)
    advance_fee_asks = _match_patterns(text, _ADVANCE_FEE_PATTERNS)
    prompt_injection_attempts = _match_patterns(text, _PROMPT_INJECTION_PATTERNS)

    score = 0
    if raw_ip_urls:
        score += 30
    if lookalike_brands:
        score += 35
    if url_shorteners:
        score += 20
    if suspicious_tlds:
        score += 20
    elif urls and not (url_shorteners or raw_ip_urls or lookalike_brands):
        score += 5

    if credential_asks:
        score += 25 + min(10, 5 * (len(credential_asks) - 1))
    if urgency_threats:
        score += 20 + min(10, 5 * (len(urgency_threats) - 1))
    if lure_patterns:
        score += 20 + min(10, 5 * (len(lure_patterns) - 1))
    if remote_access_or_apk:
        score += 45
    if advance_fee_asks:
        score += 25
    if prompt_injection_attempts:
        score += 30

    heuristic_score = max(0, min(100, score))

    return {
        "urls": urls,
        "domains": domains,
        "url_shorteners": url_shorteners,
        "suspicious_tlds": suspicious_tlds,
        "raw_ip_urls": raw_ip_urls,
        "lookalike_brands": lookalike_brands,
        "credential_asks": credential_asks,
        "urgency_threats": urgency_threats,
        "lure_patterns": lure_patterns,
        "remote_access_or_apk": remote_access_or_apk,
        "advance_fee_asks": advance_fee_asks,
        "prompt_injection_attempts": prompt_injection_attempts,
        "heuristic_score": heuristic_score,
    }
