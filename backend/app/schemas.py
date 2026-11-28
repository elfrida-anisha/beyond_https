from __future__ import annotations

import ipaddress
import re
from typing import Annotated, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator


def normalize_host(value: str) -> str:
    host = value.strip().rstrip(".").lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or len(host) > 253 or any(char in host for char in "/?#@: "):
        raise ValueError("Expected a hostname without a scheme, path, or credentials")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError("Hostname is not valid IDNA") from error
    labels = host.split(".")
    label_pattern = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    if len(host) > 253 or any(not label_pattern.fullmatch(label) for label in labels):
        raise ValueError("Hostname contains an invalid DNS label")
    return host


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DomainObservation(StrictModel):
    host: str = Field(max_length=253)
    request_count: int = Field(ge=0, le=1_000_000)
    resource_types: list[Annotated[str, Field(max_length=32)]] = Field(default_factory=list, max_length=10)

    @field_validator("host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        return normalize_host(value)


class RedirectHop(StrictModel):
    from_host: str = Field(max_length=253)
    to_host: str = Field(max_length=253)

    @field_validator("from_host", "to_host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        return normalize_host(value)


class PageFormMetadata(StrictModel):
    form_count: int = Field(default=0, ge=0, le=100)
    password_form_count: int = Field(default=0, ge=0, le=100)
    cross_host_password_form_count: int = Field(default=0, ge=0, le=100)
    bitb_detected: bool = Field(default=False)


class BrowserSessionRequest(StrictModel):
    top_level_host: str = Field(max_length=253)
    domains: list[DomainObservation] = Field(max_length=100)
    cross_host_post_count: int = Field(ge=0, le=100_000)
    redirects: list[RedirectHop] = Field(max_length=20)
    page_forms: PageFormMetadata | None = None
    tls_state: Literal["secure", "insecure", "broken"] | None = None
    tls_certificate_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    include_urlscan: bool = False
    include_google_safe_browsing: bool = False
    include_domain_age: bool = False
    include_urlvet: bool = False
    include_groq_explanation: bool = False

    @field_validator("top_level_host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        return normalize_host(value)


class AnalyzeLinkRequest(StrictModel):
    url: str = Field(min_length=8, max_length=2048)
    include_urlscan: bool = False
    include_google_safe_browsing: bool = False
    include_domain_age: bool = False
    include_urlvet: bool = False
    include_groq_explanation: bool = False

    @field_validator("url")
    @classmethod
    def validate_and_canonicalize_url(cls, value: str) -> str:
        if any(ord(char) < 0x20 for char in value):
            raise ValueError("URL contains control characters")
        try:
            parts = urlsplit(value.strip())
            hostname = parts.hostname
            port = parts.port
        except ValueError as error:
            raise ValueError("URL is malformed") from error
        if parts.scheme.lower() not in {"http", "https"} or not hostname:
            raise ValueError("Only absolute HTTP and HTTPS URLs can be checked")
        if parts.username is not None or parts.password is not None:
            raise ValueError("URLs containing credentials cannot be checked")
        host = normalize_host(hostname)
        authority = f"[{host}]" if ":" in host else host
        if port is not None:
            authority = f"{authority}:{port}"
        return urlunsplit((parts.scheme.lower(), authority, parts.path or "/", parts.query, ""))


class HistoryVisitRequest(StrictModel):
    url: str = Field(min_length=8, max_length=2048)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return AnalyzeLinkRequest(url=value).url


class Signal(StrictModel):
    code: str = Field(max_length=64)
    summary: str = Field(max_length=300)
    points: int = Field(ge=0, le=100)


class Source(StrictModel):
    name: str = Field(max_length=64)
    status: str = Field(max_length=64)
    detail: str | None = Field(default=None, max_length=300)


class BrowserSessionResponse(StrictModel):
    schema_version: Literal["1"] = "1"
    verdict: Literal["low", "caution", "high", "unknown"]
    risk_score: int = Field(ge=0, le=100)
    confidence: Literal["low", "medium", "high"]
    signals: list[Signal]
    sources: list[Source]
    recommendation: str
    ai_explanation: str | None = Field(default=None, max_length=1200)
    checked_at: str
