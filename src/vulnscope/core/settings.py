"""Typed settings from environment variables and an optional YAML file.

Precedence (highest first): environment (``VULNSCOPE_*``), settings file, defaults. There are no
secrets in this phase; ``redact`` exists so that anything that later prints settings or logs
configuration masks values whose names look secret.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator

from vulnscope.core.errors import ConfigurationError, ManifestError
from vulnscope.core.yamlio import load_yaml_file

ENV_PREFIX = "VULNSCOPE_"
SETTINGS_FILE_ENV = "VULNSCOPE_SETTINGS_FILE"
_SECRET_HINTS = ("secret", "token", "password", "passwd", "api_key", "apikey", "private_key")


class Settings(BaseModel):
    """Runtime configuration. Paths are relative to the working directory unless absolute."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scopes_dir: Path = Path("scopes")
    audit_log_path: Path = Path("data/audit.jsonl")
    workspace_dir: Path = Path("workspace")
    evidence_dir: Path = Path("evidence")
    max_policy_age_days: Annotated[int, Field(ge=1, le=3650)] = 180
    # Ecosystems the researcher can analyse (rubric criterion C4); empty means C4 stays unknown.
    supported_ecosystems: tuple[str, ...] = ()
    # PostgreSQL is the target (``postgresql+psycopg://user:pass@host/db``); SQLite is the local
    # default so the tool runs without a server. Never print this value: use ``redact_url``.
    database_url: SecretStr = SecretStr("sqlite:///data/vulnscope.db")
    nvd_api_key: SecretStr | None = None
    advisory_cache_dir: Path = Path("data/http-cache")

    @field_validator("supported_ecosystems", mode="before")
    @classmethod
    def _split_commas(cls, value: Any) -> Any:
        if isinstance(value, str):
            return tuple(part.strip().lower() for part in value.split(",") if part.strip())
        return value

    @classmethod
    def load(cls, env: Mapping[str, str] | None = None) -> Settings:
        """Build settings from ``env`` (default: ``os.environ``) and the optional settings file."""
        env = os.environ if env is None else env
        values: dict[str, Any] = {}
        file_name = env.get(SETTINGS_FILE_ENV)
        if file_name:
            try:
                data = load_yaml_file(Path(file_name))
            except ManifestError as exc:
                raise ConfigurationError(str(exc)) from exc
            if data is None:
                data = {}
            if not isinstance(data, dict):
                raise ConfigurationError("settings file must be a YAML mapping")
            values.update(data)
        known = set(cls.model_fields)
        for key, value in env.items():
            if key.startswith(ENV_PREFIX) and key != SETTINGS_FILE_ENV:
                name = key.removeprefix(ENV_PREFIX).lower()
                if name not in known:
                    raise ConfigurationError(f"unknown setting {key}")
                values[name] = value
        try:
            return cls.model_validate(values)
        except ValidationError as exc:
            raise ConfigurationError(f"invalid settings: {exc}") from exc


def redact(values: Mapping[str, Any]) -> dict[str, Any]:
    """Copy ``values`` with anything secret-looking replaced by ``'***'`` (recursively)."""
    cleaned: dict[str, Any] = {}
    for key, value in values.items():
        if any(hint in key.lower() for hint in _SECRET_HINTS):
            cleaned[key] = "***"
        elif isinstance(value, Mapping):
            cleaned[key] = redact(value)
        else:
            cleaned[key] = value
    return cleaned


_URL_PASSWORD = re.compile(r"(://[^:/@\s]+:)[^@/\s]+@")


def redact_url(url: str) -> str:
    """Mask the password in a database URL: ``postgresql://u:secret@h/d`` -> ``...u:***@h/d``."""
    return _URL_PASSWORD.sub(r"\1***@", url)
