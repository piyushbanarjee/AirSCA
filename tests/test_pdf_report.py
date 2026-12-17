"""Tests for offline PDF report rendering and POST /api/scans/{id}/report.pdf."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from api.routers import scans as scans_router
from services.pdf_report import PdfRendererUnavailableError, render_html_to_pdf


def test_render_html_to_pdf_produces_valid_pdf_offline() -> None:
    html = (
        "<!DOCTYPE html><html><head><meta charset='utf-8'></head>"
        "<body><h1>AirSCA Test Report</h1>"
        "<svg viewBox='0 0 100 20' width='100' height='20'>"
        "<rect x='0' y='0' width='80' height='16' fill='#16a34a'/></svg>"
        "<script>window.__ran=true;</script></body></html>"
    )
    pdf = render_html_to_pdf(html)
    assert pdf.startswith(b"%PDF-")
    assert b"%%EOF" in pdf[-64:]


def test_report_pdf_route_requires_auth_and_valid_scan(
    client: TestClient, viewer_token: str
) -> None:
    unauth = client.post(
        f"/api/scans/{uuid.uuid4()}/report.pdf",
        json={"html": "<html><body>test</body></html>"},
    )
    assert unauth.status_code == 401

    missing = client.post(
        f"/api/scans/{uuid.uuid4()}/report.pdf",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={"html": "<html><body>test</body></html>"},
    )
    assert missing.status_code == 404


def test_report_pdf_route_returns_pdf_and_handles_missing_renderer(
    client: TestClient,
    analyst_token: str,
    viewer_token: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan_res = client.post(
        "/api/scans",
        headers={"Authorization": f"Bearer {analyst_token}"},
        json={"content": "requests==2.25.0\n", "filename": "requirements.txt"},
    )
    assert scan_res.status_code == 201, scan_res.text
    scan_id = scan_res.json()["id"]

    pdf_res = client.post(
        f"/api/scans/{scan_id}/report.pdf",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={"html": "<!DOCTYPE html><html><body><h1>AirSCA</h1></body></html>"},
    )
    assert pdf_res.status_code == 200, pdf_res.text
    assert pdf_res.headers["content-type"].startswith("application/pdf")
    assert f"airsca-report-{scan_id[:8]}.pdf" in pdf_res.headers["content-disposition"]
    assert pdf_res.content.startswith(b"%PDF-")
    assert b"%%EOF" in pdf_res.content[-64:]

    def _missing_renderer(_html: str) -> bytes:
        raise PdfRendererUnavailableError("no local browser")

    monkeypatch.setattr(scans_router, "render_html_to_pdf", _missing_renderer)
    unavailable = client.post(
        f"/api/scans/{scan_id}/report.pdf",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={"html": "<html><body>test</body></html>"},
    )
    assert unavailable.status_code == 501
