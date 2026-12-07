"""Bounded transport attribution against the pinned SDK, without protocol changes."""
import asyncio
import json

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.version import SUPPORTED_PROTOCOL_VERSIONS

from google_seo_mcp.consumer_auth import (
    AUDIT_METHODS, AUDIT_PATH_CLASSES, AUDIT_PROTOCOL_VERSIONS, AUDIT_REFUSALS,
    _bounded_audit_payload, _sdk_refusal, _transport_attribution,
)
from tests.test_http_transport import LiveServer
from tests.test_consumer_auth import config, entry, perform
from google_seo_mcp.consumer_auth import ConsumerKeyEdgeMiddleware, ConsumerKeyRegistry, EDGE_REFUSAL_CODES


@pytest.mark.parametrize("reason", sorted(EDGE_REFUSAL_CODES))
def test_edge_reason_is_actual_reject_code(monkeypatch, reason):
    rows = []
    monkeypatch.setattr("google_seo_mcp.consumer_auth.emit_hosted_audit", lambda logger, row: rows.append(row))
    app = ConsumerKeyEdgeMiddleware(None, ConsumerKeyRegistry.model_validate(
        dict(version=1, consumers=[entry()])), config())
    async def admission(scope, receive, send):
        await app._reject(send, 400, reason)
    app._admit = admission
    asyncio.run(perform(app))
    assert len(rows) == 1 and rows[0]["refusal_reason"] == reason
    assert rows[0]["consumer"] is None


@pytest.mark.parametrize("method,session,expected,status", [
    ("GET", None, "sdk_missing_session", 400),
    ("DELETE", "invented-unknown-session", "sdk_unknown_session", 404),
    ("POST", "invented-stale-session", "sdk_unknown_session", 404),
])
def test_stateful_sdk_transport_refusals(monkeypatch, method, session, expected, status):
    """Exercise real SDK branches, not a proposal to change production to stateful."""
    from mcp.server.streamable_http import StreamableHTTPServerTransport
    rows = []
    monkeypatch.setattr("google_seo_mcp.consumer_auth.emit_hosted_audit", lambda logger, row: rows.append(row))
    transport = StreamableHTTPServerTransport("invented-current-session", is_json_response_enabled=True)
    app = ConsumerKeyEdgeMiddleware(transport.handle_request,
        ConsumerKeyRegistry.model_validate(dict(version=1, consumers=[entry()])), config())
    headers = [(b"host", b"testserver"), (b"authorization", b"Bearer fixture-a"),
               (b"accept", b"application/json, text/event-stream"), (b"content-type", b"application/json")]
    if session is not None:
        headers.append((b"mcp-session-id", session.encode()))
    async def exercise():
        async with transport.connect():
            return await perform(app, method=method, headers=headers,
                chunks=[dict(type="http.request", body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}', more_body=False)])
    sent = asyncio.run(exercise())
    assert sent[0]["status"] == status
    assert rows[0]["refusal_reason"] == expected
    assert "invented-" not in json.dumps(rows)


BASE = dict(request_id="a" * 32, consumer=None, tool=None, outcome="denied",
            duration_ms=1, status=400)


def test_response_observer_bounded_and_pass_through(monkeypatch):
    import google_seo_mcp.consumer_auth as audit
    rows, prefixes = [], []
    original = audit._sdk_refusal
    monkeypatch.setattr(audit, "emit_hosted_audit", lambda logger, row: rows.append(row))
    def observed(status, prefix):
        prefixes.append(len(prefix))
        return original(status, prefix)
    monkeypatch.setattr(audit, "_sdk_refusal", observed)
    chunks = [b"private-response-" * 100, b"private-later-" * 100, b"final"]
    async def sdk(scope, receive, send):
        await send(dict(type="http.response.start", status=400, headers=[]))
        for index, chunk in enumerate(chunks):
            await send(dict(type="http.response.body", body=chunk, more_body=index < 2))
    app = ConsumerKeyEdgeMiddleware(sdk, ConsumerKeyRegistry.model_validate(
        dict(version=1, consumers=[entry()])), config())
    sent = asyncio.run(perform(app))
    assert prefixes == [512]
    assert [message["body"] for message in sent[1:]] == chunks
    assert rows[0]["refusal_reason"] == "sdk_other"
    assert "private-" not in json.dumps(rows)

FIELDS = {"method": AUDIT_METHODS, "path_class": AUDIT_PATH_CLASSES,
          "protocol_version": AUDIT_PROTOCOL_VERSIONS, "refusal_reason": AUDIT_REFUSALS}


@pytest.mark.parametrize("field,value", [(f, v) for f, vs in FIELDS.items() for v in sorted(vs)])
def test_each_enum(field, value):
    assert _bounded_audit_payload(dict(BASE, **{field: value})) == dict(BASE, **{field: value})


@pytest.mark.parametrize("field", list(FIELDS))
@pytest.mark.parametrize("value", ["unbounded-private-value", None, 1, True, [], {}])
def test_reject_bad_enum(field, value):
    assert _bounded_audit_payload(dict(BASE, **{field: value})) is None


@pytest.mark.parametrize("value", [True, False])
def test_session_boolean(value):
    assert _bounded_audit_payload(dict(BASE, session_id_present=value))["session_id_present"] is value


@pytest.mark.parametrize("value", [0, 1, "true", None, [], {}])
def test_reject_bad_boolean(value):
    assert _bounded_audit_payload(dict(BASE, session_id_present=value)) is None


@pytest.mark.parametrize("version", sorted(AUDIT_PROTOCOL_VERSIONS - {"absent", "other"}))
def test_supported_header_version(version):
    scope = dict(path="/mcp", method="POST", headers=[(b"mcp-protocol-version", version.encode())])
    assert _transport_attribution(scope)["protocol_version"] == version
    scope["headers"] *= 2
    assert _transport_attribution(scope)["protocol_version"] == "other"


def test_header_presence_past_admission_limit_and_large_names():
    headers = [(b"irrelevant", b"x")] * 101 + [
        (b"mcp-session-id", b""), (b"x" * 17000, b"private")]
    row = _transport_attribution(dict(path="/mcp", method="POST", headers=headers))
    assert row["session_id_present"] is True and row["protocol_version"] == "absent"


def test_old_schema_and_oauth_route_not_loosened():
    assert _bounded_audit_payload(BASE) == BASE
    assert _bounded_audit_payload(dict(BASE, route="mcp", code="oauth_invalid_request")) is None
    assert _bounded_audit_payload(dict(BASE, consumer="github:invented", status=401)) is None
    assert AUDIT_PROTOCOL_VERSIONS - {"absent", "other"} == set(SUPPORTED_PROTOCOL_VERSIONS)


@pytest.mark.parametrize("path,expected", [("/mcp", "mcp"), ("/mcp/", "mcp"),
    ("/healthz", "healthz"), ("/.well-known/private-value", "well_known"),
    ("/token", "/token"), ("/private-value", "other")])
def test_scope_classes(path, expected):
    row = _transport_attribution(dict(path=path, method="PRIVATE", headers=[
        (b"mcp-session-id", b"private-value"), (b"mcp-protocol-version", b"private-value")]))
    assert row == dict(method="other", path_class=expected, session_id_present=True, protocol_version="other")
    assert "private-value" not in json.dumps(row)


@pytest.mark.parametrize("code,message,reason", [
    (-32700, "Parse error: private", "sdk_invalid_json"),
    (-32602, "Validation error: private", "sdk_invalid_jsonrpc"),
    (-32600, "Bad Request: Missing session ID", "sdk_missing_session"),
    (-32600, "Bad Request: Unsupported protocol version: private", "sdk_protocol_version"),
    (-32600, "Unrecognized private error", "sdk_other"),
])
def test_bounded_sdk_code_mapping(code, message, reason):
    body = json.dumps(dict(jsonrpc="2.0", id="server-error", error=dict(code=code, message=message)), separators=(",", ":")).encode()
    assert _sdk_refusal(400, body[:512]) == reason
    assert _sdk_refusal(400, body[:10]) == "sdk_other"


def test_real_stateless_sdk_lifecycle_and_refusals(tmp_path):
    """Production is stateless: don't invent missing/stale-session refusals."""
    first = LiveServer(tmp_path / "first", slow=True, google="available").start()
    stale = "invented-stale-session"
    headers = dict(first.headers(), Accept="application/json, text/event-stream")
    try:
        with httpx.Client(trust_env=False, timeout=5) as client:
            with client.stream("GET", first.url + "/mcp", headers=headers) as response:
                assert response.status_code == 200
            response = client.delete(first.url + "/mcp", headers=dict(headers, **{"mcp-session-id": stale}))
            assert response.status_code == 405
    finally:
        first.stop()
    restarted = LiveServer(tmp_path / "restarted", slow=True, google="available").start()
    try:
        headers = dict(restarted.headers(), Accept="application/json, text/event-stream")
        with httpx.Client(trust_env=False, timeout=5) as client:
            body = dict(jsonrpc="2.0", id=1, method="ping")
            response = client.post(restarted.url + "/mcp", headers=dict(headers, **{"mcp-session-id": stale}), json=body)
            assert response.status_code == 200
            assert client.post(restarted.url + "/mcp", headers=dict(headers, **{"mcp-protocol-version": "unsupported"}), json=body).status_code == 400
            assert client.post(restarted.url + "/mcp", headers=dict(headers, Accept="text/plain"), json=body).status_code == 406
            assert client.post(restarted.url + "/mcp", headers=dict(headers, **{"Content-Type": "text/plain"}), content="{}").status_code == 400
            assert client.post(restarted.url + "/mcp", headers=dict(headers, **{"Content-Type": "application/json"}), content="{").status_code == 400
            assert client.post(restarted.url + "/mcp", headers=headers, json={"private": "not-jsonrpc"}).status_code == 400
        async def sdk_call():
            async with httpx.AsyncClient(headers=restarted.headers(), trust_env=False) as client:
                async with streamable_http_client(restarted.url + "/mcp", http_client=client) as (read, write, _):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        result = await session.list_tools()
                        assert len(result.tools) == 52
                        await session.send_ping()
        asyncio.run(sdk_call())
    finally:
        restarted.stop()
    rows = [json.loads(line) for line in (first.logs() + restarted.logs()).splitlines()]
    transports = [row for row in rows if "status" in row]
    assert all(set(row) == set(BASE) | set(FIELDS) | {"session_id_present"} for row in transports)
    for status, reason in [(405, "sdk_method_not_allowed"), (400, "sdk_protocol_version"),
        (406, "sdk_accept"), (400, "sdk_content_type"), (400, "sdk_invalid_json"), (400, "sdk_invalid_jsonrpc")]:
        assert any(row["status"] == status and row["refusal_reason"] == reason for row in transports)
    assert any(row["status"] == 200 and row["method"] == "POST" and row["session_id_present"] for row in transports)
    assert stale not in json.dumps(rows)
