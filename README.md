# Scam Shield

Instant, mobile-first scam checker for Indian SMS, WhatsApp forwards, UPI requests, emails, and screenshots.

## The Problem

India sees millions of financial and cyber fraud attempts every year through fake bank KYC SMSs, UPI "collect request" traps disguised as cashback/prizes, electricity/SIM cut-off threats, "digital arrest" impersonation calls, and malicious APK/AnyDesk links. Many victims—especially seniors and first-time smartphone users—receive these on WhatsApp or SMS and have seconds to decide whether a message is genuine.

## Screenshots

> Screenshot placeholder: add lightweight (<200 KB) mobile screenshots here if needed, keeping total repository size well under 10 MB.

## Features

- **Text & Screenshot Analysis**: Paste an SMS/WhatsApp/email message or upload a PNG/JPEG/WEBP screenshot (auto-compressed client-side before upload).
- **Hybrid Scoring Engine**: Combines deterministic Indian scam heuristics (lookalike domains, URL shorteners, suspicious TLDs, raw IP URLs, OTP/PIN/CVV asks, urgency/threats, AnyDesk/APK traps, Hindi/Hinglish phrases) with Gemini structured JSON analysis.
- **English & Hindi (हिंदी)**: Full UI and AI explanations/warnings in English or Devanagari Hindi.
- **Family Warning & India Reporting**: Ready-to-forward WhatsApp warning, Web Share API support, and one-tap **Call 1930** / `cybercrime.gov.in` links.
- **Mobile-First & Fast on 3G/4G**: ~41 KB static payload, no web fonts, GZip compression, dark/light mode, and 48x48px+ touch targets.

## How It Works

```text
[User Text / Screenshot]
          |
          v
[Validation & Sanitization] ---> (400 / 413 / 415 / 422 / 429 on invalid/rate-limited)
          |
          +------------------------+
          |                        |
          v                        v
[Deterministic Heuristics]   [Gemini Developer API]
(URLs, TLDs, OTP, Hindi)     (Structured JSON + OCR)
          |                        |
          +-----------+------------+
                      |
                      v
        [Hybrid Score Fusion (0.7*AI + 0.3*Heuristics + Safety Floors)]
                      |
                      v
        [Verdict: safe | suspicious | likely_scam + Actionable Advice]
```

## Tech Stack

- **Backend**: Python 3.12+, FastAPI, Uvicorn, Pydantic v2, `python-multipart`, `google-genai`
- **Frontend**: Vanilla HTML5, CSS3, ES6 JavaScript (no build step, no external CDN dependencies)
- **Testing**: `pytest`, `pytest-asyncio`, `pytest-cov`, `httpx`
- **Deployment**: Docker + Google Cloud Run

## Project Structure

```text
scam-shield/
  app/
    __init__.py
    config.py          # Environment configuration
    gemini_service.py  # Async Gemini client, retry, fallback, error mapping
    heuristics.py      # Deterministic Indian scam signal detector
    main.py            # FastAPI routes, middleware, static serving
    prompts.py         # Prompt-injection boundary & tag neutralization
    schemas.py         # Pydantic v2 schemas
    scoring.py         # Hybrid score fusion, floors, verdict thresholds
    security.py        # Magic-byte validation, rate limiter, security headers
  static/
    app.js
    icon.svg
    index.html
    manifest.webmanifest
    styles.css
  tests/
    conftest.py
    test_api.py
    test_frontend.py
    test_gemini_service.py
    test_heuristics.py
    test_scoring.py
    test_security.py
  .dockerignore
  .env.example
  .gitignore
  Dockerfile
  LICENSE
  pytest.ini
  requirements.txt
  requirements-dev.txt
  README.md
```

## Local Setup

Get a Gemini API key from [Google AI Studio](https://aistudio.google.com/).

### Windows (PowerShell)

```powershell
cd scam-shield
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
Copy-Item .env.example .env
# Edit .env and set GEMINI_API_KEY=your_key_here
.\venv\Scripts\python.exe -m uvicorn app.main:app --port 8080
```

Open `http://localhost:8080` in your browser.

Run tests:

```powershell
.\venv\Scripts\python.exe -m pytest -q --cov=app --cov-report=term-missing
```

### macOS / Linux

```bash
cd scam-shield
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
cp .env.example .env
# Edit .env and set GEMINI_API_KEY=your_key_here
uvicorn app.main:app --port 8080
```

Open `http://localhost:8080` in your browser.

Run tests:

```bash
pytest -q --cov=app --cov-report=term-missing
```

## Configuration

| Variable | Default | Description |
|---|---|---|
| `GEMINI_API_KEY` | *(required at request time)* | Gemini Developer API key |
| `GEMINI_MODEL` | `gemini-3.7-flash` | Primary Gemini model |
| `GEMINI_FALLBACK_MODEL` | `gemini-3.6-flash` | Fallback model if primary is unavailable |
| `MAX_TEXT_CHARS` | `3000` | Maximum sanitized message characters |
| `MAX_IMAGE_BYTES` | `4194304` | Maximum upload size in bytes (4 MB) |
| `RATE_LIMIT_PER_MINUTE` | `10` | Per-IP sliding-window limit per minute |
| `GEMINI_TIMEOUT_SECONDS` | `30` | Request timeout for Gemini calls |
| `PORT` | `8080` | HTTP server port |

## Security and Privacy Design

- **Zero Content Storage**: Messages and screenshots are processed in memory and never persisted to disk or a database.
- **Privacy-Safe Logging**: Logs record only `request_id`, HTTP `status`, `latency_ms`, and `verdict`—never message text, image bytes, or API keys.
- **Strict CSP & Security Headers**: `default-src 'self'`, no inline scripts or styles, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and `Cache-Control: no-store` on `/api/*`.
- **Magic-Byte Upload Validation**: Verifies PNG/JPEG/WEBP headers by reading bounded chunks up to 4 MB, ignoring client-supplied `Content-Type` and file extensions.
- **In-Memory Sliding-Window Rate Limiter**: Uses the first `X-Forwarded-For` IP behind Cloud Run's proxy, returns `429` with `Retry-After`, and prunes stale entries.
- **Prompt-Injection Defense**: Isolates untrusted input inside `<untrusted_message>` tags, neutralizes literal closing tags, and treats AI-override attempts as a red flag.
- **Secret Management**: API keys are injected via environment variables or Google Cloud Secret Manager—never committed to Git or baked into Docker images.

## Accessibility Notes

- Semantic HTML5 landmarks (`header`, `main`, `footer`, `article`, `section`) with `lang` dynamically updated (`en` / `hi`).
- Accessible ARIA tablist (`role="tablist"`, `role="tab"`, `aria-selected`, `aria-controls`) and live status regions (`role="status"`, `role="alert"`).
- Keyboard-focusable result heading (`tabindex="-1"`) with smooth scroll respecting `prefers-reduced-motion`.
- High-contrast light and dark color schemes following `prefers-color-scheme`, >=16px body/form typography, and >=48x48px touch targets.

## Deploy to Google Cloud Run

1. Authenticate and select your GCP project:
   ```bash
   gcloud auth login
   gcloud config set project PROJECT_ID
   ```

2. Enable required APIs:
   ```bash
   gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com secretmanager.googleapis.com
   ```

3. Store your Gemini API key in Secret Manager (via stdin so it never appears in shell history or files):
   - **macOS / Linux**:
     ```bash
     read -rs KEY && printf "%s" "$KEY" | gcloud secrets create gemini-api-key --data-file=-
     ```
   - **Windows (PowerShell)**:
     ```powershell
     $sec = Read-Host "Enter GEMINI_API_KEY" -AsSecureString
     $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
     [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) | gcloud secrets create gemini-api-key --data-file=-
     ```

4. Grant the Cloud Run runtime service account access to the secret (replace `PROJECT_NUMBER` with your GCP project number):
   ```bash
   gcloud secrets add-iam-policy-binding gemini-api-key \
     --member="serviceAccount:PROJECT_NUMBER-compute@developer.gserviceaccount.com" \
     --role="roles/secretmanager.secretAccessor"
   ```

5. Deploy from source:
   ```bash
   gcloud run deploy scam-shield \
     --source . \
     --region asia-south1 \
     --allow-unauthenticated \
     --set-secrets GEMINI_API_KEY=gemini-api-key:latest \
     --set-env-vars GEMINI_MODEL=gemini-3.7-flash \
     --max-instances 3 \
     --memory 512Mi
   ```

## Troubleshooting

| Issue | Likely Cause | Fix |
|---|---|---|
| `503 Analysis service is not configured` | Missing `GEMINI_API_KEY` | Set `GEMINI_API_KEY` in `.env` locally or `--set-secrets` on Cloud Run |
| `429 Too many requests` / `503 Service is busy` | Local rate limit (10/min) or Gemini quota exceeded | Wait for `Retry-After` seconds or raise `RATE_LIMIT_PER_MINUTE` / check AI Studio quota |
| Secret Manager `PERMISSION_DENIED` | Runtime service account lacks `secretAccessor` | Run `gcloud secrets add-iam-policy-binding` for `PROJECT_NUMBER-compute@developer.gserviceaccount.com` |
| Container failed to start / listen on `PORT` | App not binding to `$PORT` | Ensure `Dockerfile` `CMD` uses `${PORT:-8080}` on `0.0.0.0` |
| `gcloud run deploy` fails on region/billing | Billing not linked or APIs not enabled | Enable billing in GCP Console and re-run `gcloud services enable ...` |

## Limitations & Disclaimer

Scam Shield is an assistive tool and **is not a substitute for official verification**. AI analysis can make mistakes. Never share your OTP, UPI PIN, CVV, or passwords with anyone. When unsure, call India's national cybercrime helpline at **1930** or report at [cybercrime.gov.in](https://cybercrime.gov.in).

Built for the PromptWars x Vantx AI Hackathon.

## License

[MIT](LICENSE)
