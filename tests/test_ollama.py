"""Unit tests for the local Ollama enrichment client and configuration."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from core.config import Settings, get_settings
from services.ollama import REQUEST_TIMEOUT_SECONDS, extract_threat_vector, ping


def test_ollama_settings_defaults_and_validation() -> None:
    settings = Settings.model_validate({})
    assert settings.OLLAMA_TIMEOUT_SECONDS == 120.0
    assert REQUEST_TIMEOUT_SECONDS == 120.0
    assert settings.OLLAMA_NUM_CTX == 2560
    assert settings.OLLAMA_NUM_PREDICT == 384
    assert settings.OLLAMA_KEEP_ALIVE == "15m"

    for field in ("OLLAMA_TIMEOUT_SECONDS", "OLLAMA_NUM_CTX", "OLLAMA_NUM_PREDICT"):
        with pytest.raises(ValueError, match="greater than zero"):
            Settings.model_validate({field: 0})


def test_extract_threat_vector_sends_vram_bounded_options_and_keep_alive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            captured["path"] = self.path
            captured["body"] = json.loads(self.rfile.read(length).decode("utf-8"))
            reply = json.dumps(
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "threat_vector": "HMAC key confusion during JWT verification",
                                "exploit_prerequisites": ["Asymmetric and HMAC keys both accepted"],
                                "mitigations": ["Upgrade PyJWT to 2.13.0 or newer"],
                                "attacker_capability": "unauthenticated remote attacker",
                                "confidence": 0.9,
                            }
                        )
                    }
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Proxy env vars must not hijack loopback requests (trust_env=False).
        monkeypatch.setenv("HTTP_PROXY", "http://192.0.2.1:3128")
        monkeypatch.setenv("HTTPS_PROXY", "http://192.0.2.1:3128")
        base_url = f"http://127.0.0.1:{server.server_port}"
        envelope = asyncio.run(
            extract_threat_vector(
                "PyJWT HMAC key confusion",
                "Public key accepted as HMAC secret.",
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "PYSEC-2026-179",
                model="llama3.2:latest",
                base_url=base_url,
            )
        )
    finally:
        server.shutdown()
        server.server_close()

    assert envelope["status"] == "ok"
    assert envelope["source"] == "model"
    assert envelope["model"] == "llama3.2:latest"
    assert captured["path"] == "/api/chat"
    assert captured["body"]["keep_alive"] == "15m"
    assert captured["body"]["options"] == {
        "temperature": 0.1,
        "num_ctx": 2560,
        "num_predict": 384,
    }


def test_extract_threat_vector_logs_warning_on_fallback(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING, logger="airsca.ollama"):
        envelope = asyncio.run(
            extract_threat_vector(
                "Remote code execution",
                "Crafted input runs arbitrary code.",
                None,
                "PYSEC-TEST-1",
                model="llama3.2:latest",
                base_url="http://127.0.0.1:1",
                timeout=1.0,
            )
        )
    assert envelope["status"] == "unavailable"
    assert envelope["source"] == "fallback"
    assert any("PYSEC-TEST-1" in record.message for record in caplog.records)


def test_ping_matches_untagged_model_against_latest_tag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            reply = json.dumps({"models": [{"name": "llama3.2:latest"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("OLLAMA_MODEL", "llama3.2")
        get_settings.cache_clear()
        probe = asyncio.run(ping(base_url=f"http://127.0.0.1:{server.server_port}"))
    finally:
        get_settings.cache_clear()
        server.shutdown()
        server.server_close()

    assert probe["reachable"] is True
    assert probe["model_present"] is True
