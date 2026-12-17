"""Offline HTML-to-PDF rendering for AirSCA risk reports.

Uses an installed local Chromium-family browser (Edge or Chrome via Playwright when
available, or direct headless CLI invocation as a fallback) with JavaScript disabled
and all network requests aborted so rendering stays strictly air-gapped.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

__all__ = ["PdfRendererUnavailableError", "render_html_to_pdf"]

_BROWSER_CHANNELS = ("msedge", "chrome")
_BROWSER_EXECUTABLES = (
    "msedge",
    "msedge.exe",
    "chrome",
    "chrome.exe",
    "google-chrome",
    "chromium",
    "chromium-browser",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
)


class PdfRendererUnavailableError(RuntimeError):
    """Raised when no local browser renderer is available to convert HTML to PDF."""


def _find_browser_executable() -> Optional[str]:
    for candidate in _BROWSER_EXECUTABLES:
        if os.path.isabs(candidate):
            if os.path.isfile(candidate):
                return candidate
        else:
            found = shutil.which(candidate)
            if found:
                return found
    return None


def _render_via_playwright(html: str) -> Optional[bytes]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None

    with sync_playwright() as pw:
        browser = None
        last_exc: Optional[Exception] = None
        for channel in _BROWSER_CHANNELS:
            try:
                browser = pw.chromium.launch(channel=channel)
                break
            except Exception as exc:  # noqa: BLE001 - try next installed channel
                last_exc = exc
        if browser is None:
            exe = _find_browser_executable()
            if exe:
                browser = pw.chromium.launch(executable_path=exe)
            else:
                try:
                    browser = pw.chromium.launch()
                except Exception as exc:  # noqa: BLE001
                    raise PdfRendererUnavailableError(
                        f"no local Chromium/Edge browser is available ({last_exc or exc})"
                    ) from exc

        try:
            context = browser.new_context(java_script_enabled=False, offline=True)
            page = context.new_page()
            page.route("**/*", lambda route: route.abort())
            page.set_content(html, wait_until="load")
            pdf_bytes = page.pdf(
                format="A4",
                print_background=True,
                margin={"top": "12mm", "right": "12mm", "bottom": "12mm", "left": "12mm"},
            )
        finally:
            browser.close()

    if not pdf_bytes.startswith(b"%PDF-"):
        raise RuntimeError("PDF renderer returned invalid PDF bytes")
    return pdf_bytes


def _render_via_browser_cli(html: str) -> bytes:
    exe = _find_browser_executable()
    if not exe:
        raise PdfRendererUnavailableError(
            "PDF export requires local Microsoft Edge or Google Chrome"
        )
    with tempfile.TemporaryDirectory(prefix="airsca_pdf_") as tmpdir:
        tmp = Path(tmpdir)
        html_file = tmp / "report.html"
        pdf_file = tmp / "report.pdf"
        user_data = tmp / "profile"
        html_file.write_text(html, encoding="utf-8")
        cmd = [
            exe,
            "--headless=new",
            "--disable-gpu",
            "--no-pdf-header-footer",
            "--proxy-server=http://127.0.0.1:0",
            f"--user-data-dir={user_data}",
            f"--print-to-pdf={pdf_file}",
            html_file.as_uri(),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0 or not pdf_file.is_file():
            detail = (proc.stderr or proc.stdout or "").strip()
            raise PdfRendererUnavailableError(
                f"local browser PDF conversion failed (exit {proc.returncode}): {detail}"
            )
        pdf_bytes = pdf_file.read_bytes()
    if not pdf_bytes.startswith(b"%PDF-"):
        raise RuntimeError("local browser CLI returned invalid PDF bytes")
    return pdf_bytes


def render_html_to_pdf(html: str) -> bytes:
    """Render a self-contained report HTML document to PDF bytes completely offline."""
    pdf_bytes = _render_via_playwright(html)
    if pdf_bytes is not None:
        return pdf_bytes
    return _render_via_browser_cli(html)
