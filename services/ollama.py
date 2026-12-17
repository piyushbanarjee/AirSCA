"""Local LLM enrichment client.

The only part of AirSCA that talks to a model. It adds *qualitative* context to an advisory
(threat vector, exploit prerequisites, mitigations, attacker capability) and is strictly
advisory: matching, CVSS scoring, severity and every other deterministic result are
computed without it. If Ollama is missing, slow or returns nonsense, enrichment degrades to
a deterministic keyword classifier that is clearly labelled
``status="unavailable"`` / ``source="fallback"``.

No exception ever escapes :func:`extract_threat_vector` or :func:`ping`.
"""

from __future__ import annotations

import json
import logging
import re
import time
from typing import Any, Optional

import httpx
from pydantic import BaseModel, Field, field_validator

from core.config import get_settings

__all__ = [
    "ThreatVectorResult",
    "extract_threat_vector",
    "fallback_result",
    "classify_offline",
    "ping",
    "SYSTEM_PROMPT",
    "REQUEST_TIMEOUT_SECONDS",
]

#: Default ceiling on the model call (allows cold-start model loading on GPU/CPU).
REQUEST_TIMEOUT_SECONDS = 120.0

#: Short timeout for the reachability probe used by ``GET /api/health``.
PING_TIMEOUT_SECONDS = 4.0

logger = logging.getLogger("airsca.ollama")

SYSTEM_PROMPT = (
    "You are a vulnerability triage assistant running fully offline inside an air-gapped "
    "software composition analysis tool. You receive one advisory and reply with ONE JSON "
    "object and nothing else. Required keys: threat_vector (one sentence naming the attack "
    "vector), exploit_prerequisites (array of short strings describing what an attacker "
    "needs), mitigations (array of short actionable strings), attacker_capability (one "
    "short phrase, e.g. 'unauthenticated remote attacker'), confidence (number between 0 "
    "and 1). Never invent a CVSS score, a severity rating, a fixed version or a package "
    "name: those are computed deterministically elsewhere. Base every statement only on the "
    "advisory text supplied."
)


class ThreatVectorResult(BaseModel):
    """Schema the model's answer must satisfy before it is trusted."""

    threat_vector: str = Field(min_length=1)
    exploit_prerequisites: list[str] = Field(default_factory=list)
    mitigations: list[str] = Field(default_factory=list)
    attacker_capability: str = ""
    confidence: float = 0.0

    @field_validator("threat_vector", "attacker_capability", mode="before")
    @classmethod
    def _coerce_text(cls, value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, (list, tuple)):
            return " ".join(str(item).strip() for item in value if item is not None).strip()
        return str(value).strip()

    @field_validator("exploit_prerequisites", "mitigations", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            parts = [part.strip(" -*\t") for part in re.split(r"[\n;]+", value)]
            return [part for part in parts if part]
        if isinstance(value, (list, tuple, set)):
            return [str(item).strip() for item in value if str(item).strip()]
        return [str(value).strip()]

    @field_validator("confidence", mode="before")
    @classmethod
    def _coerce_confidence(cls, value: Any) -> float:
        try:
            number = float(value)
        except (TypeError, ValueError):
            return 0.0
        if number != number:
            return 0.0
        if number > 1.0:
            number = number / 100.0 if number <= 100.0 else 1.0
        return max(0.0, min(1.0, number))

    def to_result(self) -> dict[str, Any]:
        """The ``result`` block of the enrichment envelope."""
        return {
            "threat_vector": self.threat_vector,
            "exploit_prerequisites": list(self.exploit_prerequisites),
            "mitigations": list(self.mitigations),
            "attacker_capability": self.attacker_capability,
            "confidence": round(float(self.confidence), 2),
        }


# --- deterministic fallback classifier -------------------------------------------------

_BASE_MITIGATIONS = (
    "Upgrade to a fixed version listed on the finding",
    "If no fix is available, remove or vendor-patch the dependency",
)

#: Ordered rules: the first rule whose keywords appear in the advisory text wins.
_RULES: tuple[dict[str, Any], ...] = (
    {
        "keywords": (
            "remote code execution",
            "arbitrary code execution",
            "arbitrary code",
            "code injection",
            "command injection",
            "os command",
            "shell command",
            "rce",
        ),
        "threat_vector": (
            "Remote code execution: attacker-controlled input reaches an execution sink in "
            "the affected package"
        ),
        "prerequisites": (
            "A request path that passes untrusted input to the vulnerable call",
            "The affected package version is loaded at runtime",
        ),
        "mitigations": (
            "Validate and allow-list any input that reaches the affected API",
            "Run the service with least privilege and no outbound network access",
        ),
        "capability": "attacker able to reach the vulnerable input path",
        "confidence": 0.55,
    },
    {
        "keywords": (
            "deserializ",
            "unserializ",
            "pickle",
            "unmarshal",
            "yaml.load",
            "object injection",
            "unsafe load",
        ),
        "threat_vector": (
            "Unsafe deserialization: untrusted serialized data is reconstructed into live "
            "objects"
        ),
        "prerequisites": (
            "The application deserializes data an attacker can influence",
            "No schema or type allow-list is applied before loading",
        ),
        "mitigations": (
            "Use a safe loader and an explicit type allow-list",
            "Sign or authenticate serialized payloads before loading them",
        ),
        "capability": "attacker able to supply serialized input",
        "confidence": 0.55,
    },
    {
        "keywords": ("sql injection", "sqli", "sql statement", "sql query"),
        "threat_vector": "SQL injection: unsanitised input is concatenated into a SQL statement",
        "prerequisites": (
            "A query built from attacker-influenced input",
            "Database reachable from the affected code path",
        ),
        "mitigations": (
            "Use parameterised queries or the ORM's bound parameters everywhere",
            "Grant the application database role only the privileges it needs",
        ),
        "capability": "attacker able to submit query parameters",
        "confidence": 0.5,
    },
    {
        "keywords": ("cross-site scripting", "cross site scripting", "xss", "html injection"),
        "threat_vector": (
            "Cross-site scripting: attacker-controlled markup is rendered into a trusted page"
        ),
        "prerequisites": (
            "User-supplied content rendered without contextual escaping",
            "A victim session that loads the affected page",
        ),
        "mitigations": (
            "Escape output per context and enable a strict Content-Security-Policy",
            "Set HttpOnly and SameSite on session cookies",
        ),
        "capability": "attacker able to store or reflect content, plus a victim browser",
        "confidence": 0.5,
    },
    {
        "keywords": (
            "path traversal",
            "directory traversal",
            "zip slip",
            "arbitrary file read",
            "arbitrary file write",
            "file disclosure",
            "../",
        ),
        "threat_vector": (
            "Path traversal: attacker-controlled path components escape the intended directory"
        ),
        "prerequisites": (
            "A filename or archive entry taken from untrusted input",
            "Process permissions that cover the targeted paths",
        ),
        "mitigations": (
            "Resolve paths and confirm they stay inside the intended root",
            "Reject absolute paths and '..' segments before use",
        ),
        "capability": "attacker able to control a path or archive entry name",
        "confidence": 0.5,
    },
    {
        "keywords": ("ssrf", "server-side request forgery", "server side request forgery"),
        "threat_vector": (
            "Server-side request forgery: the service is coerced into issuing attacker-chosen "
            "requests"
        ),
        "prerequisites": (
            "A URL or host taken from untrusted input",
            "Network egress from the service to the targeted address",
        ),
        "mitigations": (
            "Allow-list destinations and refuse loopback/link-local targets",
            "Terminate outbound requests at an egress proxy",
        ),
        "capability": "attacker able to supply a target URL",
        "confidence": 0.5,
    },
    {
        "keywords": (
            "denial of service",
            "denial-of-service",
            "resource exhaustion",
            "infinite loop",
            "regular expression denial",
            "redos",
            "memory exhaustion",
            "uncontrolled recursion",
            "crash",
        ),
        "threat_vector": (
            "Denial of service: crafted input drives unbounded CPU, memory or recursion use"
        ),
        "prerequisites": (
            "An input size or pattern the attacker controls",
            "No request timeout or size cap on the affected path",
        ),
        "mitigations": (
            "Cap request size, nesting depth and processing time",
            "Apply rate limits in front of the affected endpoint",
        ),
        "capability": "attacker able to send repeated or oversized requests",
        "confidence": 0.45,
    },
    {
        "keywords": (
            "authentication bypass",
            "authorization bypass",
            "auth bypass",
            "improper access control",
            "privilege escalation",
            "incorrect permission",
            "session fixation",
            "signature verification",
        ),
        "threat_vector": (
            "Access control failure: an authentication or authorization check can be bypassed"
        ),
        "prerequisites": (
            "Reachability of the affected endpoint or token-verification path",
            "The vulnerable version performs the weak check",
        ),
        "mitigations": (
            "Re-verify authorization server-side on every request",
            "Rotate credentials and invalidate sessions after upgrading",
        ),
        "capability": "attacker with network access and no valid credentials",
        "confidence": 0.5,
    },
    {
        "keywords": ("prototype pollution", "__proto__", "constructor.prototype"),
        "threat_vector": (
            "Prototype pollution: attacker-controlled keys mutate shared object prototypes"
        ),
        "prerequisites": (
            "A deep merge, clone or query parser fed with untrusted keys",
            "Application logic that trusts inherited properties",
        ),
        "mitigations": (
            "Reject '__proto__', 'constructor' and 'prototype' keys on untrusted input",
            "Use null-prototype objects or Map for untrusted key/value data",
        ),
        "capability": "attacker able to submit structured input",
        "confidence": 0.45,
    },
    {
        "keywords": (
            "information disclosure",
            "sensitive information",
            "leak",
            "exposure of private",
            "credentials in",
        ),
        "threat_vector": "Information disclosure: the flaw exposes data to an unauthorised party",
        "prerequisites": (
            "Access to the interface or artefact that leaks the data",
            "Sensitive data present in the affected component",
        ),
        "mitigations": (
            "Rotate anything that may have been exposed",
            "Reduce what the component logs, returns and stores",
        ),
        "capability": "attacker able to observe the affected output",
        "confidence": 0.4,
    },
)

_GENERIC_RULE: dict[str, Any] = {
    "threat_vector": (
        "Unclassified vulnerability: the advisory text does not name a recognised attack "
        "pattern, so treat the deterministic CVSS score and the affected version range as "
        "the authoritative signal"
    ),
    "prerequisites": (
        "The affected package version is present in the deployed application",
        "The vulnerable code path is reachable in this deployment",
    ),
    "mitigations": (
        "Review the advisory text and the upstream patch before deciding",
        "Confirm whether the affected code path is reachable in this application",
    ),
    "capability": "undetermined from the advisory text",
    "confidence": 0.25,
}

_VECTOR_METRICS: tuple[tuple[str, str], ...] = (
    ("AV:N", "Network-reachable attack surface (AV:N)"),
    ("AV:A", "Adjacent-network access required (AV:A)"),
    ("AV:L", "Local access to the host required (AV:L)"),
    ("AV:P", "Physical access required (AV:P)"),
    ("AC:L", "Low attack complexity (AC:L)"),
    ("AC:H", "High attack complexity - conditions must be won (AC:H)"),
    ("PR:N", "No privileges required (PR:N)"),
    ("PR:L", "Low-privilege account required (PR:L)"),
    ("PR:H", "High-privilege account required (PR:H)"),
    ("UI:N", "No user interaction required (UI:N)"),
    ("UI:R", "A user must be induced to act (UI:R)"),
)


def _capability_from_vector(vector: str) -> Optional[str]:
    """Describe the attacker implied by the CVSS vector, when one is available."""
    if not vector:
        return None
    upper = vector.upper()
    if "AV:N" in upper:
        reach = "remote"
    elif "AV:A" in upper:
        reach = "adjacent-network"
    elif "AV:L" in upper:
        reach = "local"
    elif "AV:P" in upper:
        reach = "physically present"
    else:
        return None
    if "PR:N" in upper:
        privilege = "unauthenticated"
    elif "PR:L" in upper:
        privilege = "low-privileged"
    elif "PR:H" in upper:
        privilege = "high-privileged"
    else:
        privilege = "authenticated"
    suffix = " with user interaction" if "UI:R" in upper else ""
    return f"{privilege} {reach} attacker{suffix}"


def classify_offline(
    summary: str, details: str, cvss_vector: Optional[str] = None
) -> dict[str, Any]:
    """Deterministic keyword classifier used whenever the model cannot be trusted.

    Pure and side-effect free: the same advisory text always produces the same result block.
    """
    haystack = " ".join(
        part for part in (summary or "", details or "", cvss_vector or "") if part
    ).lower()
    vector = (cvss_vector or "").strip()

    rule = _GENERIC_RULE
    for candidate in _RULES:
        if any(keyword in haystack for keyword in candidate["keywords"]):
            rule = candidate
            break

    prerequisites = list(rule["prerequisites"])
    for token, description in _VECTOR_METRICS:
        if token in vector.upper() and description not in prerequisites:
            prerequisites.append(description)

    mitigations = list(_BASE_MITIGATIONS) + [
        item for item in rule["mitigations"] if item not in _BASE_MITIGATIONS
    ]

    capability = _capability_from_vector(vector) or rule["capability"]

    return ThreatVectorResult(
        threat_vector=str(rule["threat_vector"]),
        exploit_prerequisites=prerequisites,
        mitigations=mitigations,
        attacker_capability=capability,
        confidence=float(rule["confidence"]),
    ).to_result()


def fallback_result(
    summary: str,
    details: str,
    cvss_vector: Optional[str] = None,
    osv_id: Optional[str] = None,
    *,
    model: Optional[str] = None,
    latency_ms: int = 0,
) -> dict[str, Any]:
    """Build the labelled offline enrichment envelope.

    ``status="unavailable"`` and ``source="fallback"`` make it unmistakable in the UI that
    the model did not author this text.
    """
    settings = get_settings()
    return {
        "status": "unavailable",
        "source": "fallback",
        "model": model or settings.OLLAMA_MODEL,
        "latency_ms": int(max(latency_ms, 0)),
        "cached": False,
        "result": classify_offline(summary, details, cvss_vector),
    }


# --- model call ------------------------------------------------------------------------


def _build_prompt(
    summary: str, details: str, cvss_vector: Optional[str], osv_id: Optional[str]
) -> str:
    """Assemble the user message from advisory text only."""
    body = (details or "").strip()
    if len(body) > 6000:
        body = body[:6000].rstrip() + "\n[truncated]"
    lines = [
        f"Advisory id: {osv_id or 'unknown'}",
        f"Summary: {(summary or '').strip() or 'not provided'}",
        f"CVSS vector: {(cvss_vector or '').strip() or 'not provided'}",
        "Details:",
        body or "not provided",
        "",
        "Reply with the JSON object only.",
    ]
    return "\n".join(lines)


def _extract_content(payload: Any) -> Optional[str]:
    """Pull the assistant text out of an Ollama ``/api/chat`` response."""
    if not isinstance(payload, dict):
        return None
    message = payload.get("message")
    if isinstance(message, dict):
        content = message.get("content")
        if isinstance(content, str) and content.strip():
            return content
    response = payload.get("response")
    if isinstance(response, str) and response.strip():
        return response
    return None


def _parse_model_json(content: str) -> dict[str, Any]:
    """Parse the model's answer, tolerating prose wrapped around the JSON object."""
    text = content.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?", "", text).strip()
        text = re.sub(r"```$", "", text).strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end <= start:
            raise
        parsed = json.loads(text[start : end + 1])
    if not isinstance(parsed, dict):
        raise ValueError("the model did not return a JSON object")
    return parsed


async def extract_threat_vector(
    summary: str,
    details: str,
    cvss_vector: Optional[str] = None,
    osv_id: Optional[str] = None,
    *,
    model: Optional[str] = None,
    base_url: Optional[str] = None,
    timeout: Optional[float] = None,
) -> dict[str, Any]:
    """Ask the local model for qualitative context about one advisory.

    Returns the enrichment envelope
    ``{status, source, model, latency_ms, cached, result{...}}``. On timeout, connection
    failure, HTTP error, invalid JSON or schema violation the deterministic fallback is
    returned with ``status="unavailable"`` and ``source="fallback"``. This function never
    raises and never influences a deterministic result.
    """
    settings = get_settings()
    model_name = model or settings.OLLAMA_MODEL
    effective_timeout = float(settings.OLLAMA_TIMEOUT_SECONDS if timeout is None else timeout)
    endpoint = f"{(base_url or settings.ollama_base_url).rstrip('/')}/api/chat"
    request_body = {
        "model": model_name,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": _build_prompt(summary, details, cvss_vector, osv_id)},
        ],
        "stream": False,
        "format": "json",
        "keep_alive": settings.OLLAMA_KEEP_ALIVE,
        "options": {
            "temperature": 0.1,
            "num_ctx": settings.OLLAMA_NUM_CTX,
            "num_predict": settings.OLLAMA_NUM_PREDICT,
        },
    }

    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=effective_timeout, trust_env=False) as client:
            response = await client.post(endpoint, json=request_body)
            response.raise_for_status()
            payload = response.json()
        content = _extract_content(payload)
        if not content:
            raise ValueError("the model returned an empty message")
        validated = ThreatVectorResult.model_validate(_parse_model_json(content))
        latency_ms = int((time.perf_counter() - started) * 1000)
        return {
            "status": "ok",
            "source": "model",
            "model": model_name,
            "latency_ms": latency_ms,
            "cached": False,
            "result": validated.to_result(),
        }
    except Exception as exc:  # noqa: BLE001 - enrichment must degrade, never fail the request
        latency_ms = int((time.perf_counter() - started) * 1000)
        logger.warning(
            "Ollama enrichment failed for %s (%s) after %dms: %s: %s",
            osv_id or "unknown",
            model_name,
            latency_ms,
            type(exc).__name__,
            exc,
        )
        return fallback_result(
            summary,
            details,
            cvss_vector,
            osv_id,
            model=model_name,
            latency_ms=latency_ms,
        )


async def ping(
    *,
    base_url: Optional[str] = None,
    model: Optional[str] = None,
    timeout: float = PING_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Probe the local Ollama service for ``GET /api/health``.

    Returns ``{"reachable", "models", "model_present", "error"}`` and never raises, so a
    dead Ollama degrades the health payload instead of failing it.
    """
    settings = get_settings()
    model_name = model or settings.OLLAMA_MODEL
    endpoint = f"{(base_url or settings.ollama_base_url).rstrip('/')}/api/tags"
    try:
        async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
            response = await client.get(endpoint)
            response.raise_for_status()
            payload = response.json()
    except Exception as exc:  # noqa: BLE001 - reachability probe must never raise
        return {
            "reachable": False,
            "models": [],
            "model_present": False,
            "error": f"{type(exc).__name__}: {exc}",
        }

    models: list[str] = []
    if isinstance(payload, dict):
        entries = payload.get("models")
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict):
                    name = entry.get("name") or entry.get("model")
                    if name:
                        models.append(str(name))
                elif entry:
                    models.append(str(entry))
    models = sorted(set(models))
    model_present = model_name in models or (
        ":" not in model_name and f"{model_name}:latest" in models
    )
    return {
        "reachable": True,
        "models": models,
        "model_present": model_present,
        "error": None,
    }
