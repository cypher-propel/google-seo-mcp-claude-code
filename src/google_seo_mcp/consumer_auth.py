"""Hash-only consumer identity and the outer HTTP admission boundary."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import math
import re
import time
import uuid
from collections import deque
from contextvars import ContextVar
from functools import lru_cache
from http import HTTPStatus
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator

from .runtime_config import ProductionRuntimeConfig

MAX_REGISTRY_BYTES = 1024 * 1024
MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_HEADER_BYTES = 16 * 1024
MAX_TOKEN_BYTES = 1024
MAX_CONSUMER_BUCKETS = 4096
CONSUMER_PATTERN = r"(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,63}|github:[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?)"
OAUTH_AUDIT_ROUTES = frozenset({"/register", "/authorize", "/token", "/auth/callback"})
OAUTH_AUDIT_CODES = frozenset({
    "oauth_invalid_request", "oauth_invalid_client", "oauth_invalid_client_metadata",
    "oauth_invalid_redirect_uri", "oauth_invalid_target", "oauth_invalid_grant",
    "oauth_unsupported_grant_type", "oauth_access_denied", "oauth_temporarily_unavailable",
    "oauth_admission_denied", "oauth_method_not_allowed", "oauth_outer_error",
})
SAFE_AUDIT_CODES = frozenset({
    "agency_discovery_incomplete", "credentials_missing", "credentials_invalid",
    "vendor_unavailable", "google_client_unavailable", "provider_unavailable",
    "provider_not_configured", "invalid_request", "provider_error", "invalid_tool_arguments",
    "tool_not_allowed", "site_denied", "deadline_exceeded", "response_too_large",
    "credentials_changed",
}) | OAUTH_AUDIT_CODES
AUDIT_METHODS = frozenset({"GET", "POST", "DELETE", "HEAD", "OPTIONS", "PUT", "PATCH", "other"})
AUDIT_PATH_CLASSES = frozenset({"mcp", "healthz", "well_known", "other"}) | OAUTH_AUDIT_ROUTES
# Match the supported versions in the pinned MCP SDK; tests pin the equality.
AUDIT_PROTOCOL_VERSIONS = frozenset({"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "absent", "other"})
EDGE_REFUSAL_CODES = frozenset({
    "headers_too_large", "invalid_request", "unauthorized", "untrusted_request",
    "local_only", "invalid_body_size", "consumer_capacity", "concurrency_limit",
    "rate_limit", "body_too_large",
})
AUDIT_REFUSALS = EDGE_REFUSAL_CODES | OAUTH_AUDIT_CODES | frozenset({
    "none", "sdk_missing_session", "sdk_unknown_session", "sdk_protocol_version",
    "sdk_accept", "sdk_content_type", "sdk_invalid_json", "sdk_invalid_jsonrpc",
    "sdk_method_not_allowed", "sdk_other", "app_other",
})
_edge_refusal_context: ContextVar[list[str] | None] = ContextVar("edge_refusal", default=None)
log = logging.getLogger(__name__)


def _transport_attribution(scope):
    """Classify only fixed names; never retain header values or a raw path."""
    method = scope.get("method")
    path = scope.get("path")
    path_class = (
        "mcp" if path in ("/mcp", "/mcp/") else "healthz" if path == "/healthz"
        else path if path in OAUTH_AUDIT_ROUTES
        else "well_known" if type(path) is str and path.startswith("/.well-known/")
        else "other"
    )
    headers = scope.get("headers", ())
    # Keep constant auxiliary space even for a header-count denial. Header
    # presence must remain truthful beyond the admission limit; never copy or
    # lowercase an attacker-sized name/value while inspecting it.
    session_present, version_count, version_value = False, 0, None
    for key, value in headers:
        if len(key) == 14 and key.lower() == b"mcp-session-id":
            session_present = True
        elif len(key) == 20 and key.lower() == b"mcp-protocol-version":
            version_count = min(2, version_count + 1)
            version_value = value if version_count == 1 and len(value) == 10 else None
    protocol = "absent" if version_count == 0 else "other"
    if version_count == 1 and version_value is not None:
        for version in AUDIT_PROTOCOL_VERSIONS - {"absent", "other"}:
            if version_value == version.encode("ascii"):
                protocol = version
                break
    return {
        "method": method if method in AUDIT_METHODS else "other",
        "path_class": path_class, "session_id_present": session_present,
        "protocol_version": protocol,
    }


def _sdk_refusal(status, prefix):
    """Map at most 512 response bytes; never format or emit the inspected bytes.

    SDK 1.30.0 shares INVALID_REQUEST across session and version failures, so
    the code alone cannot distinguish them. Match fixed SDK message prefixes,
    not reflected suffixes. Unknown, truncated and future formats fail closed.
    """
    if status == 405:
        return "sdk_method_not_allowed"
    if status == 406:
        return "sdk_accept"
    if status == 415 or (status == 400 and prefix == b"Invalid Content-Type header"):
        return "sdk_content_type"
    if status == 404:
        return "sdk_unknown_session"
    if status == 400:
        match = re.match(rb'^\{"jsonrpc":"2.0","id":"server-error","error":\{"code":(-?[0-9]{1,8}),"message":"', prefix)
        if match:
            code = int(match[1])
            if code == -32700:
                return "sdk_invalid_json"
            if code == -32602:
                return "sdk_invalid_jsonrpc"
            message_prefix = prefix[match.end():]
            if code == -32600 and message_prefix.startswith(b"Bad Request: Missing session ID\""):
                return "sdk_missing_session"
            if code == -32600 and message_prefix.startswith(b"Bad Request: Unsupported protocol version: "):
                return "sdk_protocol_version"
    return "sdk_other"
Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", strict=True)]

# An in-process capability, never accepted from JSON or a logger's name. Only
# controlled request/tool emitters use this; arbitrary Python code is trusted.
_HOSTED_AUDIT_MARKER = object()

@lru_cache(maxsize=1)
def _audit_tool_names() -> frozenset[str]:
    from .tool_policy import ProductionToolPolicy

    return ProductionToolPolicy().names


def _bounded_audit_payload(payload: dict) -> dict | None:
    """Select exact bounded scalar fields without formatting arbitrary objects."""
    if type(payload) is not dict or not {
        "request_id", "consumer", "tool", "outcome", "duration_ms"
    } <= payload.keys():
        return None
    request_id = payload.get("request_id")
    consumer = payload.get("consumer")
    tool = payload.get("tool")
    outcome = payload.get("outcome")
    duration = payload.get("duration_ms")
    status = payload.get("status")
    if (type(request_id) is not str
            or re.fullmatch(r"[0-9a-f]{32}", request_id) is None):
        return None
    if consumer is not None and (
        type(consumer) is not str
        or re.fullmatch(CONSUMER_PATTERN, consumer) is None
    ):
        return None
    if tool is not None and (
        type(tool) is not str or (tool != "denied" and tool not in _audit_tool_names())
    ):
        return None
    if type(outcome) is not str or outcome not in ("success", "error", "denied"):
        return None
    if (type(duration) not in (int, float) or not 0 <= duration <= 86400000
            or (type(duration) is float and not math.isfinite(duration))):
        return None
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        return None
    if status == 401 and consumer is not None and consumer.startswith("github:"):
        return None
    safe = {
        "request_id": request_id, "consumer": consumer, "tool": tool,
        "outcome": outcome, "duration_ms": duration,
    }
    if "status" in payload:
        safe["status"] = status
    if "code" in payload:
        code = payload["code"]
        if code is not None and (type(code) is not str or code not in SAFE_AUDIT_CODES):
            return None
        safe["code"] = code
    if "google_requests" in payload:
        count = payload["google_requests"]
        if type(count) is not int or not 0 <= count <= 2**63 - 1:
            return None
        safe["google_requests"] = count
    if "skipped_properties" in payload:
        skipped = payload["skipped_properties"]
        if type(skipped) is not int or not 1 <= skipped <= 10000:
            return None
        safe["skipped_properties"] = skipped
    if "route" in payload:
        route = payload["route"]
        if type(route) is not str or route not in OAUTH_AUDIT_ROUTES:
            return None
        # OAuth refusals never attribute a GitHub login or a tool.
        if consumer is not None or tool is not None or payload.get("code") not in OAUTH_AUDIT_CODES:
            return None
        safe["route"] = route
    for field, allowed in (
        ("method", AUDIT_METHODS), ("path_class", AUDIT_PATH_CLASSES),
        ("refusal_reason", AUDIT_REFUSALS), ("protocol_version", AUDIT_PROTOCOL_VERSIONS),
    ):
        if field in payload:
            value = payload[field]
            if type(value) is not str or value not in allowed:
                return None
            safe[field] = value
    if "session_id_present" in payload:
        if type(payload["session_id_present"]) is not bool:
            return None
        safe["session_id_present"] = payload["session_id_present"]
    return safe


def emit_hosted_audit(logger: logging.Logger, audit_payload: dict) -> None:
    """Emit controlled audit provenance only after scalar schema validation."""
    safe = _bounded_audit_payload(audit_payload)
    if safe is not None:
        logger.info(
            json.dumps(safe, separators=(",", ":"), allow_nan=False),
            extra={"_hosted_audit_marker": _HOSTED_AUDIT_MARKER},
        )


def emit_oauth_refusal(scope, status, code):
    """Use the established marked sink with enum-only OAuth provenance."""
    emit_hosted_audit(log, {
        "request_id": scope.get("request_id") or uuid.uuid4().hex,
        "consumer": None, "tool": None, "outcome": "denied",
        "duration_ms": 0, "status": status,
        "route": scope.get("path"), "code": code,
    })


def _hosted_audit_message(record: logging.LogRecord) -> str | None:
    """Reconstruct marked records; never call getMessage/str/repr on input."""
    if type(record) is not logging.LogRecord:
        return None
    fields = record.__dict__
    if fields.get("_hosted_audit_marker") is not _HOSTED_AUDIT_MARKER:
        return None
    name = fields.get("name")
    if type(name) is not str or name not in (
        "google_seo_mcp.audit", "google_seo_mcp.consumer_auth"
    ):
        return None
    message, args = fields.get("msg"), fields.get("args")
    if (type(message) is not str or len(message) > 2048
            or type(args) is not tuple or len(args) != 0
            or fields.get("exc_info") is not None
            or fields.get("stack_info") is not None):
        return None
    try:
        safe = _bounded_audit_payload(json.loads(message))
    except (ValueError, TypeError, RecursionError):
        return None
    return json.dumps(safe, separators=(",", ":"), allow_nan=False) if safe is not None else None


class ConsumerKeyEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)
    consumer_id: Identifier
    key_id: Identifier
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$", strict=True, repr=False)
    enabled: StrictBool


class ConsumerKeyRegistry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)
    version: Literal[1]
    consumers: tuple[ConsumerKeyEntry, ...] = Field(min_length=1, max_length=4096)

    @field_validator("version", mode="before")
    @classmethod
    def strict_version(cls, value):
        if type(value) is not int or value != 1:
            raise ValueError("invalid registry version")
        return value

    @model_validator(mode="after")
    def unique_entries(self) -> ConsumerKeyRegistry:
        if len({entry.key_id for entry in self.consumers}) != len(self.consumers):
            raise ValueError("duplicate key identifiers")
        if len({entry.sha256 for entry in self.consumers}) != len(self.consumers):
            raise ValueError("duplicate digests")
        if not any(entry.enabled for entry in self.consumers):
            raise ValueError("no active consumers")
        return self


class AuthenticatedConsumer(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    consumer_id: Annotated[str, Field(pattern="^" + CONSUMER_PATTERN + "$", strict=True)]
    key_id: Identifier


consumer_context: ContextVar[AuthenticatedConsumer | None] = ContextVar(
    "authenticated_consumer", default=None
)
request_id_context: ContextVar[str | None] = ContextVar("request_id", default=None)
# Mutable request-local cell survives AnyIO context copying into sync workers.
google_request_count: ContextVar[list[int] | None] = ContextVar("google_request_count", default=None)
# Search Console properties left out of this call's discovery: not websites.
gsc_skipped_properties: ContextVar[list[int] | None] = ContextVar("gsc_skipped_properties", default=None)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate registry field")
        result[key] = value
    return result


def load_consumer_key_registry(path: str | Path) -> ConsumerKeyRegistry:
    try:
        with Path(path).open("rb") as registry_file:
            raw = registry_file.read(MAX_REGISTRY_BYTES + 1)
        if len(raw) > MAX_REGISTRY_BYTES:
            raise ValueError("registry too large")
        return ConsumerKeyRegistry.model_validate(json.loads(raw, object_pairs_hook=_unique_object))
    except (OSError, ValueError, TypeError, RecursionError):
        raise ValueError("invalid consumer key registry") from None


def verify_consumer_key(token: str, registry: ConsumerKeyRegistry) -> AuthenticatedConsumer | None:
    if not isinstance(token, str) or not re.fullmatch(r"[\x21-\x7e]{1,1024}", token):
        return None
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    matched = None
    for entry in registry.consumers:
        if entry.enabled:
            equal = hmac.compare_digest(digest, entry.sha256)
            if equal:
                matched = AuthenticatedConsumer(consumer_id=entry.consumer_id, key_id=entry.key_id)
    return matched


class ConsumerKeyEdgeMiddleware:
    """Single-process dual admission with lazy, bounded, idle-expiring buckets."""

    def __init__(self, app, registry: ConsumerKeyRegistry, config: ProductionRuntimeConfig,
                 *, oauth_provider=None):
        self.app, self.registry, self.config = app, registry, config
        self.oauth_provider = oauth_provider
        self._public_paths = frozenset(route.path for route in oauth_provider.routes) if oauth_provider else frozenset()
        self._inflight = {}
        self._requests = {}

    async def _reject(self, send, status: int, code: str, retry: int | None = None):
        refusal = _edge_refusal_context.get()
        if refusal is not None:
            refusal[0] = code
        headers = [(b"content-type", b"application/json"), (b"cache-control", b"no-store")]
        if status == 401:
            challenge = (
                'Bearer resource_metadata="' + self.config.public_base_url
                + '/.well-known/oauth-protected-resource/mcp"'
                if self.oauth_provider else "Bearer"
            )
            headers.append((b"www-authenticate", challenge.encode("ascii")))
        if retry is not None:
            headers.append((b"retry-after", str(retry).encode("ascii")))
        body = json.dumps({"error": code}).encode("ascii")
        headers.append((b"content-length", str(len(body)).encode("ascii")))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self._admit(scope, receive, send)
        request_id = uuid.uuid4().hex
        scope["request_id"] = request_id
        oauth_route = self.oauth_provider is not None and scope.get("path") in OAUTH_AUDIT_ROUTES
        if oauth_route:
            scope["oauth_edge_audit"] = True
        context_token = request_id_context.set(request_id)
        consumer_token = consumer_context.set(None)
        scope.pop("authenticated_consumer", None)
        started, status = time.monotonic(), None
        attribution = _transport_attribution(scope)
        edge_refusal = ["none"]
        edge_token = _edge_refusal_context.set(edge_refusal)
        response_prefix = bytearray()

        async def audited_send(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                # SDK Streamable HTTP uses HTTPStatus enums; convert this known
                # trusted enum before the audit schema's exact-integer check.
                if type(status) is HTTPStatus:
                    status = status.value
            elif (message["type"] == "http.response.body" and status is not None
                    and 400 <= status < 500 and attribution["path_class"] == "mcp"
                    and edge_refusal[0] == "none"):
                response_prefix.extend(message.get("body", b"")[:512 - len(response_prefix)])
            await send(message)

        try:
            return await self._admit(scope, receive, audited_send)
        finally:
            consumer = scope.get("authenticated_consumer")
            refusal_reason = "none"
            if status is not None and 400 <= status < 500:
                refusal_reason = edge_refusal[0]
                if refusal_reason == "none":
                    refusal_reason = (
                        scope.get("oauth_refusal_code", "oauth_method_not_allowed" if status == 405
                                  else "oauth_admission_denied") if oauth_route
                        else _sdk_refusal(status, bytes(response_prefix))
                        if attribution["path_class"] == "mcp" else "app_other"
                    )
            response_prefix.clear()
            if oauth_route and (status is None or status >= 400):
                fallback = (
                    "oauth_outer_error" if status is None or status >= 500
                    else "oauth_method_not_allowed" if status == 405
                    else "oauth_admission_denied"
                )
                emit_oauth_refusal(scope, status, scope.get("oauth_refusal_code", fallback))
            emit_hosted_audit(
                log, {
                    "request_id": request_id,
                    "consumer": consumer.consumer_id if consumer else None,
                    "tool": None,
                    "outcome": "error"
                    if status is None or status >= 500
                    else ("denied" if status >= 400 else "success"),
                    "status": status,
                    "duration_ms": round((time.monotonic() - started) * 1000, 3),
                    **attribution, "refusal_reason": refusal_reason,
                },
            )
            consumer_context.reset(consumer_token)
            request_id_context.reset(context_token)
            _edge_refusal_context.reset(edge_token)

    async def _admit(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        headers = scope.get("headers", [])
        # Bounded parsing happens before reading any body or invoking the SDK.
        if len(headers) > 100 or sum(len(k) + len(v) for k, v in headers) > MAX_HEADER_BYTES:
            return await self._reject(send, 431, "headers_too_large")
        values = {}
        for key, value in headers:
            values.setdefault(key.lower(), []).append(value)
        path, method = scope.get("path"), scope.get("method")
        liveness = path == "/healthz" and method == "GET"
        readiness = path == "/readyz"
        public_oauth = path in self._public_paths
        if public_oauth and len(values.get(b"authorization", [])) > 1:
            return await self._reject(send, 400, "invalid_request")
        consumer = None
        if not liveness and not readiness and not public_oauth:
            auth = values.get(b"authorization", [])
            if len(auth) != 1 or len(auth[0]) > MAX_TOKEN_BYTES + 7:
                return await self._reject(send, 401, "unauthorized")
            try:
                scheme, token = auth[0].decode("ascii").split(" ", 1)
            except (UnicodeDecodeError, ValueError):
                return await self._reject(send, 401, "unauthorized")
            if scheme != "Bearer":
                return await self._reject(send, 401, "unauthorized")
            consumer = verify_consumer_key(token, self.registry)
            if consumer is None and self.oauth_provider is not None:
                verified = await self.oauth_provider.load_access_token(token)
                if (verified is not None and verified.resource == self.config.public_base_url + "/mcp"
                        and verified.expires_at is not None and verified.expires_at > time.time()
                        and type(verified.subject) is str
                        and re.fullmatch(r"github:[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?", verified.subject)):
                    consumer = AuthenticatedConsumer(consumer_id=verified.subject, key_id="oauth")
            if consumer is None:
                return await self._reject(send, 401, "unauthorized")
            # Attribute authenticated denials as well as dispatched requests.
            # The outer request finally restores context on every return path.
            consumer_context.set(consumer)
            scope["authenticated_consumer"] = consumer
        host, origin = values.get(b"host", []), values.get(b"origin", [])
        if len(host) != 1 or len(origin) > 1:
            return await self._reject(send, 403, "untrusted_request")
        try:
            trusted = host[0].decode("ascii").lower() in self.config.accepted_hosts
            trusted = trusted and (
                not origin or origin[0].decode("ascii") in self.config.accepted_origins
            )
        except UnicodeDecodeError:
            trusted = False
        if not trusted:
            return await self._reject(send, 403, "untrusted_request")
        if readiness:
            try:
                local = ipaddress.ip_address(scope["client"][0]).is_loopback
            except (ValueError, KeyError, TypeError, IndexError):
                local = False
            if not local:
                return await self._reject(send, 403, "local_only")
        if consumer is None and not public_oauth:
            return await self.app(scope, receive, send)
        lengths = values.get(b"content-length", [])
        body_limit = 16384 if public_oauth else MAX_BODY_BYTES
        if (
            len(lengths) > 1
            or (
                lengths
                and (
                    not re.fullmatch(rb"[0-9]{1,10}", lengths[0])
                    or int(lengths[0]) > body_limit
                )
            )
            or (lengths and b"transfer-encoding" in values)
        ):
            return await self._reject(send, 413, "invalid_body_size")
        name = consumer.consumer_id if consumer else None
        if name is not None:
            now = time.monotonic()
            for candidate in list(self._requests):
                queue = self._requests[candidate]
                while queue and queue[0] <= now - 60:
                    queue.popleft()
                if not queue and not self._inflight[candidate]:
                    del self._requests[candidate]
                    del self._inflight[candidate]
            if name not in self._requests:
                if len(self._requests) >= MAX_CONSUMER_BUCKETS:
                    return await self._reject(send, 429, "consumer_capacity", 60)
                self._requests[name] = deque(maxlen=60)
                self._inflight[name] = 0
            requests = self._requests[name]
            if self._inflight[name] >= 2:
                return await self._reject(send, 429, "concurrency_limit", 1)
            if len(requests) >= 60:
                return await self._reject(
                    send, 429, "rate_limit", max(1, math.ceil(60 - now + requests[0]))
                )
            # No awaits between checking and reserving process-local slots.
            requests.append(now)
            self._inflight[name] += 1
        try:
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                if message["type"] != "http.request":
                    return await self._reject(send, 400, "invalid_request")
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > body_limit:
                    return await self._reject(send, 413, "body_too_large")
                body.extend(chunk)
                if not message.get("more_body", False):
                    break
            if lengths and len(body) != int(lengths[0]):
                return await self._reject(send, 413, "invalid_body_size")
            delivered = False

            async def buffered_receive():
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": bytes(body), "more_body": False}
                return await receive()

            return await self.app(scope, buffered_receive, send)
        finally:
            if name is not None:
                self._inflight[name] -= 1
