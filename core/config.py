"""Application configuration.

A single :class:`Settings` object, loaded from the process environment with ``.env`` as a
fallback, is the only source of runtime configuration. Everything else imports
:func:`get_settings`, which is cached for the lifetime of the process.
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Annotated

from pydantic import ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# Project root is the directory that contains core/, db/, services/, api/, static/, scripts/.
PROJECT_ROOT: Path = Path(__file__).resolve().parents[1]

#: Fallback used when neither the environment nor ``.env`` supplies DATABASE_URL.
#: PostgreSQL 16 on loopback, database ``airsca``, role ``airsca``.
DEFAULT_DATABASE_URL = "postgresql+psycopg://airsca:airsca@127.0.0.1:5432/airsca"

#: Shipped placeholder signing key; startup warns when it (or a short key) is in use.
DEFAULT_JWT_SECRET = "change-me-this-is-not-a-secret"


class Settings(BaseSettings):
    """Runtime settings for the AirSCA backend."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- persistence -------------------------------------------------------------------
    DATABASE_URL: str = DEFAULT_DATABASE_URL

    # --- offline posture ---------------------------------------------------------------
    OFFLINE_MODE: bool = True

    # --- local LLM (qualitative enrichment only; never affects deterministic results) ---
    OLLAMA_URL: str = "http://127.0.0.1:11434"
    OLLAMA_MODEL: str = "llama3.2:3b"
    OLLAMA_TIMEOUT_SECONDS: float = 120.0
    OLLAMA_NUM_CTX: int = 2560
    OLLAMA_NUM_PREDICT: int = 384
    OLLAMA_KEEP_ALIVE: str = "15m"

    # --- ingestion limits --------------------------------------------------------------
    MAX_UPLOAD_BYTES: int = 2097152
    DATASETS_DIR: Path = Path("./datasets")
    #: Body cap for every route except POST /api/scans (which uses MAX_UPLOAD_BYTES).
    MAX_REQUEST_BYTES: int = 1048576

    # --- authentication ----------------------------------------------------------------
    JWT_SECRET: str = DEFAULT_JWT_SECRET
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 480
    #: Failed sign-ins per (username, client) inside the window before a lockout.
    LOGIN_MAX_FAILURES: int = 5
    LOGIN_WINDOW_SECONDS: int = 900
    LOGIN_LOCKOUT_SECONDS: int = 900

    # --- matching scope ----------------------------------------------------------------
    #: Catalog ecosystems consulted when matching. NVD rows are keyed by CPE product names
    #: that collide with unrelated PyPI names, so the default is PyPI only. An empty list
    #: means every ecosystem.
    MATCH_ECOSYSTEMS: Annotated[list[str], NoDecode] = ["PyPI"]

    # --- import reachability -----------------------------------------------------------
    #: Directories under which ``project_path`` may point. Relative entries resolve against
    #: the AirSCA project root (never the working directory); UNC/device entries are ignored.
    REACHABILITY_ALLOWED_ROOTS: Annotated[list[str], NoDecode] = ["./projects"]
    REACHABILITY_MAX_FILES: int = 20000
    REACHABILITY_MAX_DIRS: int = 10000
    REACHABILITY_MAX_WALK_SECONDS: float = 30.0
    #: Files above this are regex-scanned by streaming instead of AST-parsed.
    REACHABILITY_MAX_FILE_BYTES: int = 2097152
    #: Files above this are not scanned at all and make the analysis incomplete.
    REACHABILITY_MAX_FALLBACK_FILE_BYTES: int = 67108864

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def _non_empty_database_url(cls, value: object) -> object:
        """An empty DATABASE_URL in ``.env`` must not produce an unusable engine."""
        if value is None or (isinstance(value, str) and not value.strip()):
            return DEFAULT_DATABASE_URL
        return value

    @field_validator("MAX_UPLOAD_BYTES")
    @classmethod
    def _positive_upload_cap(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("MAX_UPLOAD_BYTES must be greater than zero")
        return value

    @field_validator(
        "MAX_REQUEST_BYTES",
        "LOGIN_MAX_FAILURES",
        "LOGIN_WINDOW_SECONDS",
        "LOGIN_LOCKOUT_SECONDS",
    )
    @classmethod
    def _positive_hardening_limit(cls, value: int, info: ValidationInfo) -> int:
        if value <= 0:
            raise ValueError(f"{info.field_name} must be greater than zero")
        return value

    @field_validator("JWT_EXPIRE_MINUTES")
    @classmethod
    def _positive_expiry(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("JWT_EXPIRE_MINUTES must be greater than zero")
        return value

    @field_validator("OLLAMA_TIMEOUT_SECONDS", "OLLAMA_NUM_CTX", "OLLAMA_NUM_PREDICT")
    @classmethod
    def _positive_ollama_limit(cls, value: int | float, info: ValidationInfo) -> int | float:
        if value <= 0:
            raise ValueError(f"{info.field_name} must be greater than zero")
        return value

    @field_validator("MATCH_ECOSYSTEMS", mode="before")
    @classmethod
    def _parse_match_ecosystems(cls, value: object) -> object:
        """Accept a JSON list or a ``,``/``;``-separated string; empty means all."""
        if value is None:
            return ["PyPI"]
        if isinstance(value, str):
            text = value.strip()
            if text.startswith("["):
                decoded = json.loads(text)
                if not isinstance(decoded, list):
                    raise ValueError("MATCH_ECOSYSTEMS must be a list of strings")
                items = [str(item) for item in decoded]
            else:
                items = text.replace(";", ",").split(",")
        elif isinstance(value, (list, tuple)):
            items = [str(item) for item in value]
        else:
            return value
        cleaned = [item.strip() for item in items if item.strip()]
        for item in cleaned:
            if len(item) > 64:
                raise ValueError("MATCH_ECOSYSTEMS entries must be 1-64 characters")
        return cleaned

    @field_validator("REACHABILITY_ALLOWED_ROOTS", mode="before")
    @classmethod
    def _parse_allowed_roots(cls, value: object) -> object:
        """Accept a JSON list (``["./projects", "D:/code"]``) or a ``;``-separated string."""
        if value is None:
            return ["./projects"]
        if isinstance(value, str):
            text = value.strip()
            if not text:
                return []
            if text.startswith("["):
                decoded = json.loads(text)
                if not isinstance(decoded, list) or not all(
                    isinstance(item, str) for item in decoded
                ):
                    raise ValueError("REACHABILITY_ALLOWED_ROOTS must be a JSON list of strings")
                return [item.strip() for item in decoded if item.strip()]
            return [item.strip() for item in text.split(";") if item.strip()]
        if isinstance(value, (list, tuple)):
            return [str(item).strip() for item in value if str(item).strip()]
        return value

    @field_validator(
        "REACHABILITY_MAX_FILES",
        "REACHABILITY_MAX_DIRS",
        "REACHABILITY_MAX_WALK_SECONDS",
        "REACHABILITY_MAX_FILE_BYTES",
        "REACHABILITY_MAX_FALLBACK_FILE_BYTES",
    )
    @classmethod
    def _positive_reachability_limit(
        cls, value: int | float, info: ValidationInfo
    ) -> int | float:
        if value <= 0:
            raise ValueError(f"{info.field_name} must be greater than zero")
        return value

    @model_validator(mode="after")
    def _resolve_paths(self) -> "Settings":
        """Resolve ``DATASETS_DIR`` and relative allowed roots against the project root."""
        datasets = self.DATASETS_DIR
        if not datasets.is_absolute():
            datasets = (PROJECT_ROOT / datasets).resolve()
        else:
            datasets = datasets.resolve()
        object.__setattr__(self, "DATASETS_DIR", datasets)

        roots: list[str] = []
        for root in self.REACHABILITY_ALLOWED_ROOTS:
            if len(root) >= 2 and root[0] in "\\/" and root[1] in "\\/":
                roots.append(root)  # network/device path: kept verbatim, ignored at use
                continue
            candidate = Path(root).expanduser()
            if not candidate.is_absolute():
                candidate = Path(os.path.normpath(PROJECT_ROOT / candidate))
            roots.append(str(candidate))
        object.__setattr__(self, "REACHABILITY_ALLOWED_ROOTS", roots)
        return self

    @property
    def project_root(self) -> Path:
        """Absolute path of the project root."""
        return PROJECT_ROOT

    @property
    def static_dir(self) -> Path:
        """Absolute path of the directory holding the single-page frontend."""
        return PROJECT_ROOT / "static"

    @property
    def ollama_base_url(self) -> str:
        """``OLLAMA_URL`` without a trailing slash, safe for path concatenation."""
        return self.OLLAMA_URL.rstrip("/")

    def database_url_safe(self) -> str:
        """``DATABASE_URL`` with the password masked, for logs and health output."""
        url = self.DATABASE_URL
        if "@" not in url or "://" not in url:
            return url
        scheme, _, remainder = url.partition("://")
        credentials, _, host = remainder.rpartition("@")
        if not credentials:
            return url
        user, sep, _password = credentials.partition(":")
        if not sep:
            return f"{scheme}://{credentials}@{host}"
        return f"{scheme}://{user}:***@{host}"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide :class:`Settings` instance."""
    return Settings()
