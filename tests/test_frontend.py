"""Frontend sanity, CSP, mobile-first, and HTTP compression/caching tests."""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from pathlib import Path

import httpx

from app.main import app

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


class _SanityHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.html_lang: str | None = None
        self.viewport_content: str | None = None
        self.inline_style_attrs: list[str] = []
        self.external_asset_urls: list[str] = []
        self.script_bodies: list[str] = []
        self._in_script = False
        self._current_script_buf: list[str] = []

        self.labels_for: set[str] = set()
        self.controls: list[dict] = []
        self._current_button: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if "style" in attr_map:
            self.inline_style_attrs.append(f"<{tag} style=...>")

        if tag == "html":
            self.html_lang = attr_map.get("lang")

        if tag == "meta" and attr_map.get("name") == "viewport":
            self.viewport_content = attr_map.get("content") or ""

        if tag == "script":
            src = attr_map.get("src") or ""
            if src.startswith(("http://", "https://")):
                self.external_asset_urls.append(src)
            self._in_script = True
            self._current_script_buf = []

        if tag == "link":
            rel = (attr_map.get("rel") or "").lower()
            href = attr_map.get("href") or ""
            if rel in ("stylesheet", "preconnect", "preload") and href.startswith(
                ("http://", "https://")
            ):
                self.external_asset_urls.append(href)

        if tag == "label" and attr_map.get("for"):
            self.labels_for.add(attr_map["for"] or "")

        if tag in ("img", "input", "textarea"):
            self.controls.append(
                {
                    "tag": tag,
                    "id": attr_map.get("id") or "",
                    "alt": attr_map.get("alt"),
                    "aria_label": attr_map.get("aria-label"),
                    "aria_labelledby": attr_map.get("aria-labelledby"),
                }
            )
        if tag == "button":
            self._current_button = {
                "tag": "button",
                "id": attr_map.get("id") or "",
                "aria_label": attr_map.get("aria-label"),
                "aria_labelledby": attr_map.get("aria-labelledby"),
                "text": "",
            }

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._current_script_buf.append(data)
        if self._current_button is not None:
            self._current_button["text"] += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._in_script:
            body = "".join(self._current_script_buf).strip()
            if body:
                self.script_bodies.append(body)
            self._in_script = False
        if tag == "button" and self._current_button is not None:
            self.controls.append(self._current_button)
            self._current_button = None


def test_index_html_csp_and_accessibility_sanity():
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    parser = _SanityHTMLParser()
    parser.feed(html)

    assert parser.html_lang == "en"
    assert parser.script_bodies == []
    assert parser.inline_style_attrs == []
    assert parser.external_asset_urls == []

    assert parser.viewport_content is not None
    assert "viewport-fit=cover" in parser.viewport_content
    assert "user-scalable=no" not in parser.viewport_content

    for ctrl in parser.controls:
        has_name = bool(
            ctrl.get("alt")
            or ctrl.get("aria_label")
            or ctrl.get("aria_labelledby")
            or (ctrl.get("id") and ctrl["id"] in parser.labels_for)
            or (ctrl.get("text") and ctrl["text"].strip())
        )
        assert has_name, f"Control missing accessible name: {ctrl}"


def test_no_service_worker_registered():
    app_js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    assert "serviceWorker" not in app_js
    assert "serviceWorker" not in index_html


def test_form_controls_font_size_at_least_16px():
    css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    # Verify button/form-control and textarea rules declare font-size >= 16px (1rem)
    assert re.search(r"button,\s*\.btn[\s\S]*?font-size:\s*1rem;", css)
    assert re.search(r"\.message-textarea\s*\{[\s\S]*?font-size:\s*1rem;", css)


async def test_manifest_gzip_and_cache_headers():
    manifest_path = STATIC_DIR / "manifest.webmanifest"
    assert manifest_path.is_file()
    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest_data["short_name"] == "Scam Shield"

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        m_res = await client.get("/manifest.webmanifest")
        assert m_res.status_code == 200
        assert m_res.headers["content-type"].startswith(
            ("application/manifest+json", "application/json")
        )

        html_res = await client.get("/", headers={"Accept-Encoding": "gzip"})
        assert html_res.status_code == 200
        assert html_res.headers.get("content-encoding") == "gzip"

        api_res = await client.get("/api/health")
        assert api_res.status_code == 200
        assert api_res.headers.get("cache-control") == "no-store"
