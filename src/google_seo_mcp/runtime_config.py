"""Validated process configuration. No credentials are opened at this boundary."""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class RuntimeConfigurationError(ValueError):
    """Safe startup error; never includes raw configuration values."""


def _authority(value: str) -> str:
    if (
        not value
        or not value.isascii()
        or any(c.isspace() for c in value)
        or any(c in value for c in "/*?#@\\%")
        or value.endswith(":")
    ):
        raise ValueError("invalid authority")
    parsed = urlsplit("//" + value)
    if parsed.path or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("invalid authority")
    if parsed.port is not None and not 1 <= parsed.port <= 65535:
        raise ValueError("invalid port")
    hostname = parsed.hostname
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        if len(hostname) > 253 or any(
            not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in hostname.split(".")
        ):
            raise ValueError("invalid hostname") from None
    return value.lower()


def _origin(value: str, *, https_only: bool = False) -> str:
    if any(c.isspace() for c in value) or "?" in value or "#" in value:
        raise ValueError("invalid origin")
    parsed = urlsplit(value)
    if parsed.scheme not in (("https",) if https_only else ("https", "http")):
        raise ValueError("invalid scheme")
    if parsed.path or parsed.query or parsed.fragment:
        raise ValueError("origin must be exact")
    return parsed.scheme + "://" + _authority(parsed.netloc)


class ProductionRuntimeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    transport: Literal["stdio", "streamable-http"] = "stdio"
    profile: Literal["legacy", "production"] = "legacy"
    host: str = "0.0.0.0"
    port: int = Field(default=8000, ge=1, le=65535, strict=True)
    public_base_url: str = "https://google-seo.mcp.propel.marketing"
    accepted_hosts: tuple[str, ...] = ()
    accepted_origins: tuple[str, ...] = ()
    consumer_keys_file: Path | None = Field(default=None, repr=False)
    team_oauth_enabled: bool = Field(default=False, strict=True)
    github_allowed_logins: tuple[str, ...] = Field(default=(), repr=False)
    github_app_file: Path = Field(default=Path("/run/secrets/github-oauth-app.json"), repr=False)
    team_client_file: Path = Field(default=Path("/run/secrets/team-oauth-client.json"), repr=False)
    oauth_state_dir: Path = Field(default=Path("/var/lib/google-seo/oauth"), repr=False)
    service_account_file: Path | None = Field(default=None, repr=False)
    google_auth_mode: Literal["legacy", "dual-user-oauth"] = "legacy"
    google_oauth_client_file: Path = Field(
        default=Path("/run/secrets/google-seo-oauth-client.json"), repr=False
    )
    google_oauth_propel_dms_file: Path = Field(
        default=Path("/run/secrets/google-seo-oauth-propel-dms.json"), repr=False
    )
    google_oauth_addourteam99_file: Path = Field(
        default=Path("/run/secrets/google-seo-oauth-addourteam99.json"), repr=False
    )
    google_approved_client_id: str | None = Field(default=None, repr=False)
    google_approved_project_id: str | None = Field(default=None, repr=False)
    require_google_credentials: bool = Field(default=False, strict=True)
    pagespeed_api_key_file: Path = Field(
        default=Path("/run/secrets/pagespeed-api-key"), repr=False
    )
    bing_credentials_file: Path = Field(
        default=Path("/run/secrets/bing-webmaster.json"), repr=False
    )
    bing_additional_credentials_files: tuple[Path, ...] = Field(default=(), repr=False)
    require_bing_credentials: bool = Field(default=False, strict=True)
    allow_indexnow: bool = Field(default=False, strict=True)
    allow_local_files: bool = Field(default=False, strict=True)
    allow_private_fetch: bool = Field(default=False, strict=True)
    allow_destructive: bool = Field(default=False, strict=True)
    debug: bool = Field(default=False, strict=True)

    @field_validator("bing_additional_credentials_files", mode="before")
    @classmethod
    def validate_bing_additional_paths(cls, value):
        if not isinstance(value, (tuple, list)) or len(value) > 3:
            raise ValueError("invalid Bing credential paths")
        return tuple(cls.validate_path(path) for path in value)

    @model_validator(mode="after")
    def distinct_bing_paths(self):
        paths = (self.bing_credentials_file,) + self.bing_additional_credentials_files
        if None in paths or len(set(paths)) != len(paths):
            raise ValueError("invalid Bing credential paths")
        return self

    @field_validator("pagespeed_api_key_file")
    @classmethod
    def validate_pagespeed_path(cls, value: Path) -> Path:
        if value != Path("/run/secrets/pagespeed-api-key"):
            raise ValueError("invalid PageSpeed key path")
        return value

    @field_validator(
        "bing_credentials_file", "consumer_keys_file", "service_account_file",
        "github_app_file", "team_client_file", "oauth_state_dir",
        "google_oauth_client_file", "google_oauth_propel_dms_file",
        "google_oauth_addourteam99_file", mode="before"
    )
    @classmethod
    def validate_path(cls, value: object) -> Path | None:
        # Lexical validation only: custody/existence checks belong to the lazy loader.
        if value is None:
            return None
        if not isinstance(value, (str, Path)):
            raise ValueError("invalid configuration path")
        text = str(value)
        if (
            not text.startswith("/")
            or any(part in ("", ".", "..") for part in text.split("/")[1:])
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in text)
            or "\\" in text
            or any(0xD800 <= ord(c) <= 0xDFFF for c in text)
        ):
            raise ValueError("invalid configuration path")
        return Path(text)

    @field_validator("google_approved_client_id", "google_approved_project_id")
    @classmethod
    def validate_binding(cls, value: str | None) -> str | None:
        if value is not None and (
            not 0 < len(value) <= 4096 or not value.isascii()
            or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)
        ):
            raise ValueError("invalid approved binding")
        return value

    @field_validator("github_allowed_logins")
    @classmethod
    def validate_github_logins(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(values) > 1024 or any(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", value) is None
            for value in values
        ):
            raise ValueError("invalid GitHub allowlist")
        return tuple(dict.fromkeys(value.lower() for value in values))

    @field_validator("host")
    @classmethod
    def validate_bind(cls, value: str) -> str:
        # Bind address only; never accept URLs, userinfo or an embedded port.
        if not value or any(c in value for c in "/@?#\\%"):
            raise ValueError("invalid bind host")
        try:
            ipaddress.ip_address(value)
        except ValueError:
            if _authority(value) != value.lower() or ":" in value:
                raise ValueError("invalid bind host") from None
        return value

    @field_validator("public_base_url")
    @classmethod
    def validate_public_url(cls, value: str) -> str:
        return _origin(value, https_only=True)

    @field_validator("accepted_hosts")
    @classmethod
    def validate_hosts(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(_authority(value) for value in values))

    @field_validator("accepted_origins")
    @classmethod
    def validate_origins(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(_origin(value) for value in values))

    @model_validator(mode="after")
    def enforce_profile(self) -> ProductionRuntimeConfig:
        if self.team_oauth_enabled and (
            self.transport != "streamable-http" or self.profile != "production"
        ):
            raise ValueError("team OAuth requires hosted production")
        if self.oauth_state_dir == Path("/run/secrets") or Path("/run/secrets") in self.oauth_state_dir.parents:
            raise ValueError("OAuth state must be outside secret custody")
        if self.transport == "streamable-http" and self.profile != "production":
            raise ValueError("HTTP requires production profile")
        if self.profile == "production":
            if self.google_auth_mode != "dual-user-oauth" or self.service_account_file is not None:
                raise ValueError("production requires exclusive dual-user-oauth mode")
            paths = (self.google_oauth_client_file, self.google_oauth_propel_dms_file,
                     self.google_oauth_addourteam99_file)
            if len(set(paths)) != 3:
                raise ValueError("production requires distinct credential paths")
            if bool(self.google_approved_client_id) != bool(self.google_approved_project_id):
                raise ValueError("production requires complete approved binding")
            if self.google_approved_client_id is not None and not self.google_approved_client_id.endswith(
                ".apps.googleusercontent.com"
            ):
                raise ValueError("invalid approved client")
            if any(
                (
                    self.allow_indexnow,
                    self.allow_local_files,
                    self.allow_private_fetch,
                    self.allow_destructive,
                    self.debug,
                )
            ):
                raise ValueError("production forbids unsafe gates")
            if self.consumer_keys_file is None:
                raise ValueError("production requires configured credential paths")
        elif self.google_auth_mode != "legacy":
            raise ValueError("legacy requires legacy authentication")
        if not self.accepted_hosts:
            public = urlsplit(self.public_base_url).netloc
            object.__setattr__(
                self,
                "accepted_hosts",
                (public, f"localhost:{self.port}", f"127.0.0.1:{self.port}", f"[::1]:{self.port}"),
            )
        if not self.accepted_origins:
            object.__setattr__(self, "accepted_origins", (self.public_base_url,))
        return self


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise RuntimeConfigurationError("invalid runtime configuration")


def _boolean(value: str) -> bool:
    if value.lower() in ("true", "1", "yes", "on", "y", "t"):
        return True
    if value.lower() in ("false", "0", "no", "off", "n", "f"):
        return False
    raise RuntimeConfigurationError("invalid runtime configuration")


def load_runtime_config(
    argv: list[str] | None = None, environ: Mapping[str, str] | None = None
) -> ProductionRuntimeConfig:
    """CLI overrides environment. Unknown options and all failures are sanitized."""
    environment = os.environ if environ is None else environ
    parser = _SafeArgumentParser(add_help=False, allow_abbrev=False)
    for option in ("transport", "host", "port", "profile"):
        parser.add_argument("--" + option)
    try:
        options = vars(parser.parse_args(argv))
        transport = options["transport"] or environment.get("GOOGLE_SEO_TRANSPORT", "stdio")
        profile = options["profile"] or environment.get(
            "GOOGLE_SEO_PROFILE", "production" if transport == "streamable-http" else "legacy"
        )
        fields = {
            "transport": transport,
            "profile": profile,
            "host": options["host"] or environment.get("GOOGLE_SEO_HOST", "0.0.0.0"),
            "port": int(options["port"] or environment.get("GOOGLE_SEO_PORT", "8000")),
            "public_base_url": environment.get(
                "GOOGLE_SEO_PUBLIC_BASE_URL", "https://google-seo.mcp.propel.marketing"
            ),
            "google_auth_mode": environment.get(
                "GOOGLE_SEO_AUTH_MODE", "dual-user-oauth" if profile == "production" else "legacy"
            ),
            "consumer_keys_file": environment.get("GOOGLE_SEO_CONSUMER_KEYS_FILE")
            or ("/run/secrets/consumer-keys.json" if profile == "production" else None),
            "github_app_file": environment.get(
                "GOOGLE_SEO_GITHUB_APP_FILE", "/run/secrets/github-oauth-app.json"
            ),
            "github_allowed_logins": tuple(
                part.strip() for part in environment.get("GOOGLE_SEO_GITHUB_ALLOWED_LOGINS", "").split(",")
                if part.strip()
            ),
            "team_client_file": environment.get(
                "GOOGLE_SEO_TEAM_CLIENT_FILE", "/run/secrets/team-oauth-client.json"
            ),
            "oauth_state_dir": environment.get(
                "GOOGLE_SEO_OAUTH_STATE_DIR", "/var/lib/google-seo/oauth"
            ),
            "service_account_file": environment.get("GOOGLE_SEO_SERVICE_ACCOUNT_FILE"),
            "google_oauth_client_file": environment.get(
                "GOOGLE_SEO_OAUTH_CLIENT_FILE", "/run/secrets/google-seo-oauth-client.json"
            ),
            "google_oauth_propel_dms_file": environment.get(
                "GOOGLE_SEO_OAUTH_PROPEL_DMS_FILE", "/run/secrets/google-seo-oauth-propel-dms.json"
            ),
            "google_oauth_addourteam99_file": environment.get(
                "GOOGLE_SEO_OAUTH_ADDOURTEAM99_FILE", "/run/secrets/google-seo-oauth-addourteam99.json"
            ),
            "google_approved_client_id": environment.get("GOOGLE_SEO_APPROVED_CLIENT_ID"),
            "google_approved_project_id": environment.get("GOOGLE_SEO_APPROVED_PROJECT_ID"),
            "bing_credentials_file": environment.get(
                "GOOGLE_SEO_BING_CREDENTIALS_FILE", "/run/secrets/bing-webmaster.json"
            ),

            "bing_additional_credentials_files": tuple(
                part.strip() for part in environment.get(
                    "GOOGLE_SEO_BING_ADDITIONAL_CREDENTIALS_FILES", "").split(",")
            ) if environment.get("GOOGLE_SEO_BING_ADDITIONAL_CREDENTIALS_FILES", "") else (),
        }
        for field, variable in (
            ("accepted_hosts", "GOOGLE_SEO_ACCEPTED_HOSTS"),
            ("accepted_origins", "GOOGLE_SEO_ACCEPTED_ORIGINS"),
        ):
            if variable in environment:
                if any(ord(character) < 32 for character in environment[variable]):
                    raise ValueError("invalid trusted authority")
                fields[field] = tuple(part.strip() for part in environment[variable].split(","))
        for field, variable in (
            ("team_oauth_enabled", "GOOGLE_SEO_TEAM_OAUTH_ENABLED"),
            ("require_google_credentials", "GOOGLE_SEO_REQUIRE_GOOGLE_CREDENTIALS"),
            ("require_bing_credentials", "GOOGLE_SEO_REQUIRE_BING_CREDENTIALS"),
            ("allow_indexnow", "GOOGLE_SEO_ALLOW_INDEXNOW"),
            ("allow_local_files", "GOOGLE_SEO_ALLOW_LOCAL_FILES"),
            ("allow_private_fetch", "GOOGLE_SEO_ALLOW_PRIVATE_FETCH"),
            ("allow_destructive", "GSC_ALLOW_DESTRUCTIVE"),
            ("debug", "GOOGLE_SEO_DEBUG"),
        ):
            fields[field] = _boolean(environment.get(variable, "false"))
        return ProductionRuntimeConfig.model_validate(fields)
    except (ValueError, TypeError, OverflowError):
        raise RuntimeConfigurationError("invalid runtime configuration") from None
