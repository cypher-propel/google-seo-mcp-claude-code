"""P3 acceptance through the real SDK/ASGI composition; providers are all fake."""

import asyncio
import base64
import hashlib
import io
import json
import logging
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from starlette.testclient import TestClient

from google_seo_mcp import auth, server
from google_seo_mcp.consumer_auth import (
    ConsumerKeyEdgeMiddleware,
    ConsumerKeyRegistry,
    _bounded_audit_payload,
    consumer_context,
    google_request_count,
)
from google_seo_mcp.http_app import create_http_app
from google_seo_mcp.runtime_config import RuntimeConfigurationError, load_runtime_config
from google_seo_mcp.team_oauth import GITHUB_TOKEN, GITHUB_USER, REDIRECT_URI
from google_seo_mcp.tool_policy import ProductionToolPolicy

BASE = "https://seo.example.test"
VERIFIER = "v" * 64
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
)


@pytest.fixture
def composition(tmp_path, monkeypatch, request):
    # A hosted service starts in a fresh process. Other unit suites leave a
    # process-wide hosted logging composition behind; reset that fixture state.
    server._restore_legacy_logging()
    previous_disable = logging.root.manager.disable
    logging.disable(logging.NOTSET)
    allowed_logins = getattr(request, "param", " Invented-Person,INVENTED-SECOND ")
    for filename, value in (
        ("github.json", {"client_id": "invented-app", "client_secret": "invented-upstream-secret"}),
        (
            "client.json",
            {"client_id": "invented-team", "client_secret": "invented-downstream-secret"},
        ),
    ):
        path = tmp_path / filename
        path.write_text(json.dumps(value))
        path.chmod(0o600)
    config = load_runtime_config(
        [],
        {
            "GOOGLE_SEO_TRANSPORT": "streamable-http",
            "GOOGLE_SEO_PUBLIC_BASE_URL": BASE,
            "GOOGLE_SEO_ACCEPTED_ORIGINS": BASE + ",https://claude.ai",
            "GOOGLE_SEO_TEAM_OAUTH_ENABLED": "true",
            "GOOGLE_SEO_GITHUB_APP_FILE": str(tmp_path / "github.json"),
            "GOOGLE_SEO_TEAM_CLIENT_FILE": str(tmp_path / "client.json"),
            "GOOGLE_SEO_OAUTH_STATE_DIR": str(tmp_path / "state"),
            "GOOGLE_SEO_OAUTH_CLIENT_FILE": str(tmp_path / "absent-google-client.json"),
            "GOOGLE_SEO_OAUTH_PROPEL_DMS_FILE": str(tmp_path / "absent-google-a.json"),
            "GOOGLE_SEO_OAUTH_ADDOURTEAM99_FILE": str(tmp_path / "absent-google-b.json"),
            **({"GOOGLE_SEO_GITHUB_ALLOWED_LOGINS": allowed_logins}
               if allowed_logins is not None else {}),
        },
    )
    registry = ConsumerKeyRegistry.model_validate(
        {
            "version": 1,
            "consumers": [
                {
                    "consumer_id": "invented-person",
                    "key_id": "invented-personal-key",
                    "sha256": hashlib.sha256(b"invented-bearer").hexdigest(),
                    "enabled": True,
                }
            ],
        }
    )
    calls = []
    logins = iter(("invented-person", "invented-second"))

    def github(request):
        calls.append(str(request.url))
        if str(request.url) == GITHUB_TOKEN:
            return httpx.Response(200, json={"access_token": "invented-github-token"})
        assert str(request.url) == GITHUB_USER
        return httpx.Response(200, json={"id": 42, "login": next(logins)})

    def fake_sites():
        return {"sites": [], "fake_identity": consumer_context.get().consumer_id}

    monkeypatch.setattr(
        server,
        "_LEGACY_TOOL_DEFINITIONS",
        [
            (fake_sites if name == "gsc_list_sites" else fn, name)
            for fn, name in server._LEGACY_TOOL_DEFINITIONS
        ],
    )
    instance = server.create_server(config)
    # No Google grant/provider qualification is claimed. Keep the real final scanner
    # but supply an empty synthetic credential set for this fake Google handler.
    monkeypatch.setattr(auth.get_google_account_registry().clients, "scan_credentials", lambda: ())
    app = create_http_app(config, registry, instance, oauth_transport=httpx.MockTransport(github))
    app._test_audit_stream = io.StringIO()
    server._hosted_audit_handler.setStream(app._test_audit_stream)
    try:
        yield app, calls, config, registry
    finally:
        server._restore_legacy_logging()
        logging.disable(previous_disable)


def sign_in(client):
    response = client.get(
        "/authorize",
        params={
            "client_id": "invented-team",
            "redirect_uri": REDIRECT_URI,
            "response_type": "code",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "resource": BASE + "/mcp",
            "state": "invented-state",
        },
    )
    assert response.status_code == 302
    state = parse_qs(urlsplit(response.headers["location"]).query)["state"][0]
    result = client.get("/auth/callback", params={"code": "invented-upstream-code", "state": state})
    assert result.status_code == 302
    code = parse_qs(urlsplit(result.headers["location"]).query)["code"][0]
    result = client.post(
        "/token",
        data={
            "client_id": "invented-team",
            "client_secret": "invented-downstream-secret",
            "grant_type": "authorization_code",
            "redirect_uri": REDIRECT_URI,
            "code_verifier": VERIFIER,
            "code": code,
            "resource": BASE + "/mcp",
        },
    )
    assert result.status_code == 200
    return result.json()["access_token"]


def rpc(client, token, method="tools/list", params=None):
    return client.post(
        "/mcp",
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": "2025-11-25",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
    )


def test_ac_7_1_public_discovery_challenge_and_guarded_routes(composition):
    app, calls, _, _ = composition
    with TestClient(app, base_url=BASE, follow_redirects=False) as client:
        resource = client.get("/.well-known/oauth-protected-resource/mcp")
        assert resource.status_code == 200
        assert resource.json()["resource"] == BASE + "/mcp"
        metadata = client.get("/.well-known/oauth-authorization-server")
        assert metadata.status_code == 200
        assert metadata.json()["registration_endpoint"] == BASE + "/register"
        assert metadata.json()["code_challenge_methods_supported"] == ["S256"]
        assert "none" in metadata.json()["token_endpoint_auth_methods_supported"]
        response = client.post("/mcp")
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == (
            'Bearer resource_metadata="' + BASE + '/.well-known/oauth-protected-resource/mcp"'
        )
        for route in (
            "/authorize",
            "/auth/callback",
            "/token",
            "/register",
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-authorization-server",
        ):
            method = client.post if route in ("/token", "/register") else client.get
            assert method(route, headers={"Origin": "https://evil.example.test"}).status_code == 403
            assert method(route, headers={"Host": "evil.example.test"}).status_code == 403
        assert client.post("/register", json={}).status_code == 400
        assert client.post("/token", content=b"x" * 16385).status_code == 413
        assert (
            client.get(
                "/.well-known/oauth-authorization-server", headers={"Origin": "https://claude.ai"}
            ).status_code
            == 200
        )
    assert not calls


def test_ac_7_2_7_3_7_6_same_catalog_and_fake_read(composition):
    app, calls, _, _ = composition
    with TestClient(app, base_url=BASE, follow_redirects=False) as client:
        oauth = sign_in(client)
        assert calls == [GITHUB_TOKEN, GITHUB_USER]
        manifests = []
        for token, identity in (
            (oauth, "github:invented-person"),
            ("invented-bearer", "invented-person"),
        ):
            listed = rpc(client, token)
            assert listed.status_code == 200
            names = [item["name"] for item in listed.json()["result"]["tools"]]
            assert len(names) == len(set(names)) == 52
            assert set(names) == ProductionToolPolicy().names
            manifests.append(names)
            response = rpc(client, token, "tools/call", {"name": "gsc_list_sites", "arguments": {}})
            assert response.status_code == 200
            assert not response.json()["result"].get("isError")
            assert identity in json.dumps(response.json()["result"])
            denied = rpc(
                client, token, "tools/call", {"name": "reload_credentials", "arguments": {}}
            )
            assert "tool_not_allowed" in denied.text
        assert manifests[0] == manifests[1]
        assert rpc(client, "invented-github-token").status_code == 401
    rows = [json.loads(line) for line in app._test_audit_stream.getvalue().splitlines()]
    for identity in ("github:invented-person", "invented-person"):
        audited = [r for r in rows if r["consumer"] == identity and r["tool"] is not None]
        assert {r["code"] for r in audited} == {None, "tool_not_allowed"}
        assert all(r["google_requests"] == 0 for r in audited)
    assert all("invented-downstream-secret" not in json.dumps(row) for row in rows)


def test_ac_7_4_rate_limits_and_namespaces(composition):
    app, _, _, _ = composition
    assert app._requests == app._inflight == {}
    with TestClient(app, base_url=BASE, follow_redirects=False) as client:
        first, second = sign_in(client), sign_in(client)
        with patch("google_seo_mcp.consumer_auth.time.monotonic", return_value=100):
            for _ in range(60):
                assert (
                    client.get("/unknown", headers={"Authorization": "Bearer " + first}).status_code
                    == 404
                )
            assert (
                client.get("/unknown", headers={"Authorization": "Bearer " + first}).status_code
                == 429
            )
            for token in (second, "invented-bearer"):
                assert rpc(client, token).status_code == 200
        assert set(app._requests) == {
            "github:invented-person",
            "github:invented-second",
            "invented-person",
        }
        with patch("google_seo_mcp.consumer_auth.time.monotonic", return_value=161):
            assert rpc(client, first).status_code == 200
            assert set(app._requests) == {"github:invented-person"}


def test_ac_7_4_concurrency_and_bounded_buckets(composition, monkeypatch):
    app, _, config, registry = composition
    with TestClient(app, base_url=BASE, follow_redirects=False) as client:
        first, second = sign_in(client), sign_in(client)
    from tests.test_consumer_auth import echo_identity, perform

    async def exercise():
        edge = ConsumerKeyEdgeMiddleware(
            echo_identity, registry, config, oauth_provider=app.oauth_provider
        )
        release, entered = asyncio.Event(), asyncio.Event()
        count = 0

        async def receive():
            nonlocal count
            count += 1
            if count == 2:
                entered.set()
            await release.wait()
            return {"type": "http.request", "body": b""}

        async def send(message):
            pass

        def headers(token):
            return [
                (b"host", b"seo.example.test"),
                (b"authorization", ("Bearer " + token).encode()),
            ]

        scope = {"type": "http", "path": "/mcp", "method": "POST", "headers": headers(first)}
        tasks = [asyncio.create_task(edge(dict(scope), receive, send)) for _ in range(2)]
        await asyncio.wait_for(entered.wait(), 2)
        try:
            assert (await perform(edge, headers=headers(first)))[0]["status"] == 429
            assert (await perform(edge, headers=headers(second)))[0]["status"] == 200
            assert (await perform(edge, headers=headers("invented-bearer")))[0]["status"] == 200
        finally:
            release.set()
            await asyncio.gather(*tasks)
        assert all(n == 0 for n in edge._inflight.values())
        monkeypatch.setattr("google_seo_mcp.consumer_auth.MAX_CONSUMER_BUCKETS", 1)
        new_edge = ConsumerKeyEdgeMiddleware(
            echo_identity, registry, config, oauth_provider=app.oauth_provider
        )
        assert (await perform(new_edge, headers=headers(first)))[0]["status"] == 200
        assert (await perform(new_edge, headers=headers(second)))[0]["status"] == 429
        assert len(new_edge._requests) == 1

    asyncio.run(exercise())


def test_safe_audit_fields_code_and_google_count():
    payload = {
        "request_id": "a" * 32,
        "consumer": "github:invented-person",
        "tool": None,
        "outcome": "error",
        "duration_ms": 1,
        "code": "provider_unavailable",
        "google_requests": 2,
    }
    assert _bounded_audit_payload(payload) == payload
    for changes in (
        {"code": "invented-private-token"},
        {"google_requests": True},
        {"google_requests": -1},
        {"consumer": "github:evil\n"},
    ):
        assert _bounded_audit_payload(payload | changes) is None


def test_google_transport_counts_attempt_not_refused_url(monkeypatch):
    import requests

    from google_seo_mcp.google_accounts.clients import GoogleAccountError, _Session

    def response(*args, **kwargs):
        value = requests.Response()
        value.status_code = 200
        value._content = b"{}"
        value._content_consumed = True
        return value

    monkeypatch.setattr(requests.Session, "send", response)
    counter = [0]
    marker = google_request_count.set(counter)
    try:
        with _Session(lambda: 60, protect=lambda value: None) as session:
            session.get("https://www.googleapis.com/webmasters/v3/sites")
            assert counter == [1]
            with pytest.raises(GoogleAccountError):
                session.get("https://evil.example.test/")
            assert counter == [1]
    finally:
        google_request_count.reset(marker)


def test_oauth_configuration_fails_closed():
    with pytest.raises(RuntimeConfigurationError):
        load_runtime_config([], {"GOOGLE_SEO_TEAM_OAUTH_ENABLED": "true"})
    with pytest.raises(RuntimeConfigurationError):
        load_runtime_config([], {"GOOGLE_SEO_OAUTH_STATE_DIR": "/run/secrets/state"})
