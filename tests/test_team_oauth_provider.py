"""Offline end-to-end SDK OAuth routes. All identities/credentials are invented."""

import asyncio
import base64
import hashlib
import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

from google_seo_mcp import team_oauth as oauth

BASE = "https://seo.example.test"
VERIFIER = "v" * 64
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
)


@pytest.fixture
def setup(tmp_path):
    github = tmp_path / "github.json"
    client = tmp_path / "client.json"
    github.write_text(
        json.dumps({"client_id": "invented-github-app", "client_secret": "invented-app-secret"})
    )
    client.write_text(
        json.dumps({"client_id": "invented-team", "client_secret": "invented-team-secret"})
    )
    github.chmod(0o600)
    client.chmod(0o600)
    calls = []

    def upstream(request):
        calls.append(request)
        if str(request.url) == oauth.GITHUB_TOKEN:
            assert request.method == "POST"
            return httpx.Response(200, json={"access_token": "invented-upstream-token"})
        assert str(request.url) == oauth.GITHUB_USER
        assert request.headers["Authorization"] == "Bearer invented-upstream-token"
        return httpx.Response(200, json={"id": 1234567, "login": "invented-person"})

    def factory(transport=None):
        return oauth.TeamOAuthProvider(
            BASE,
            github,
            client,
            tmp_path / "state",
            transport=transport or httpx.MockTransport(upstream),
            github_allowed_logins=("invented-person",),
        )

    provider = factory()
    browser = TestClient(Starlette(routes=provider.routes), base_url=BASE, follow_redirects=False)
    return provider, browser, factory, client, calls


def begin(browser, **overrides):
    params = {
        "client_id": "invented-team",
        "redirect_uri": oauth.REDIRECT_URI,
        "response_type": "code",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "state": "invented-downstream-state",
        "resource": BASE + "/mcp",
        "scope": "mcp",
    }
    params.update(overrides)
    return browser.get("/authorize", params=params)


def finish(browser, response):
    state = parse_qs(urlsplit(response.headers["location"]).query)["state"][0]
    response = browser.get(
        "/auth/callback", params={"state": state, "code": "invented-upstream-code"}
    )
    assert response.status_code == 302
    query = parse_qs(urlsplit(response.headers["location"]).query)
    assert query["state"] == ["invented-downstream-state"]
    return query["code"][0], state


def exchange(browser, code, basic=False, **overrides):
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": oauth.REDIRECT_URI,
        "code_verifier": VERIFIER,
        "resource": BASE + "/mcp",
    }
    headers = {}
    if basic:
        headers["Authorization"] = (
            "Basic " + base64.b64encode(b"invented-team:invented-team-secret").decode()
        )
    else:
        data.update(client_id="invented-team", client_secret="invented-team-secret")
    data.update(overrides)
    return browser.post("/token", data=data, headers=headers)


def refresh(browser, token, **overrides):
    data = {
        "grant_type": "refresh_token",
        "refresh_token": token,
        "client_id": "invented-team",
        "client_secret": "invented-team-secret",
        "resource": BASE + "/mcp",
    }
    data.update(overrides)
    return browser.post("/token", data=data)


@pytest.mark.parametrize("basic", [False, True])
def test_flow_hash_only_reconstruct_refresh_and_replay(setup, basic):
    provider, browser, factory, _, calls = setup
    response = begin(browser)
    assert response.status_code == 302
    assert "Secure" in response.headers["set-cookie"]
    assert "HttpOnly" in response.headers["set-cookie"]
    code, state = finish(browser, response)
    assert len(calls) == 2
    result = exchange(browser, code, basic=basic)
    assert result.status_code == 200
    tokens = result.json()
    assert tokens["access_token"] != "invented-upstream-token"
    assert exchange(browser, code).json()["error"] == "invalid_grant"
    assert (
        browser.get("/auth/callback", params={"state": state, "code": "invented-again"}).status_code
        == 400
    )
    replacement = factory()
    verified = asyncio.run(replacement.load_access_token(tokens["access_token"]))
    assert verified.subject == "github:invented-person"
    assert verified.resource == BASE + "/mcp"
    new_browser = TestClient(Starlette(routes=replacement.routes), base_url=BASE)
    rotated = refresh(new_browser, tokens["refresh_token"])
    assert rotated.status_code == 200
    assert refresh(new_browser, tokens["refresh_token"]).json()["error"] == "invalid_grant"
    assert asyncio.run(replacement.load_access_token(rotated.json()["access_token"]))
    raw = provider.db_path.read_bytes()
    for value in [
        code,
        state,
        tokens["access_token"],
        tokens["refresh_token"],
        rotated.json()["access_token"],
        rotated.json()["refresh_token"],
        "invented-upstream-token",
        "invented-app-secret",
        "invented-team-secret",
    ]:
        assert value.encode() not in raw


@pytest.mark.parametrize(
    "overrides",
    [
        {"resource": "https://wrong.example.test/mcp"},
        {"resource": ""},
        {"redirect_uri": "https://evil.example.test/callback"},
        {"redirect_uri": oauth.REDIRECT_URI + "/"},
        {"code_challenge_method": "plain"},
        {"code_challenge_method": ""},
        {"code_challenge": "short"},
        {"client_id": "https://evil.example.test/client.json"},

    ],
)
def test_authorize_rejections(setup, overrides):
    _, browser, _, _, calls = setup
    response = begin(browser, **overrides)
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_request"}
    assert not calls


def test_token_boundaries_and_refresh_scope_resource(setup):
    _, browser, _, _, _ = setup
    code, _ = finish(browser, begin(browser))
    for overrides in [
        {"client_secret": ""},
        {"client_secret": "wrong"},
        {"code_verifier": "w" * 64},
        {"redirect_uri": "https://evil.example.test"},
        {"resource": BASE + "/other"},
        {"resource": ""},
        {"client_id": "invented-other"},
    ]:
        response = exchange(browser, code, **overrides)
        assert response.status_code in (400, 401)
        assert set(response.json()) == {"error"}
    tokens = exchange(browser, code).json()
    assert refresh(browser, tokens["refresh_token"], resource=BASE + "/other").status_code == 400
    rotated = refresh(browser, tokens["refresh_token"], scope="admin")
    assert rotated.status_code == 200
    assert rotated.json()["scope"] == "mcp"
    assert refresh(browser, tokens["refresh_token"]).status_code == 400


def test_cookie_binding_and_state_single_use(setup):
    provider, browser, _, _, calls = setup
    started = begin(browser)
    state = parse_qs(urlsplit(started.headers["location"]).query)["state"][0]
    outsider = TestClient(Starlette(routes=provider.routes), base_url=BASE)
    assert (
        outsider.get("/auth/callback", params={"state": state, "code": "invented"}).status_code
        == 400
    )
    assert not calls
    finish(browser, started)
    assert (
        browser.get("/auth/callback", params={"state": state, "code": "invented"}).status_code
        == 400
    )
    assert len(calls) == 2


def test_omitted_pkce_parameters_cannot_issue_a_token(setup):
    _, browser, _, _, calls = setup
    params = {
        "client_id": "invented-team",
        "redirect_uri": oauth.REDIRECT_URI,
        "response_type": "code",
        "resource": BASE + "/mcp",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
    }
    for field in ("code_challenge", "code_challenge_method"):
        incomplete = {key: value for key, value in params.items() if key != field}
        response = browser.get("/authorize", params=incomplete)
        assert response.status_code == 400
        assert response.json() == {"error": "invalid_request"}
        assert not calls
    code, _ = finish(browser, begin(browser))
    response = browser.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": "invented-team",
            "client_secret": "invented-team-secret",
            "redirect_uri": oauth.REDIRECT_URI,
            "resource": BASE + "/mcp",
        },
    )
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_request"}
    assert exchange(browser, code).status_code == 200


def test_rotation_invalidates_tokens_and_pending_codes(setup):
    provider, browser, factory, client_file, _ = setup
    code, _ = finish(browser, begin(browser))
    tokens = exchange(browser, code).json()
    pending, _ = finish(browser, begin(browser))
    client_file.write_text(
        json.dumps({"client_id": "invented-team", "client_secret": "invented-rotated-secret"})
    )
    replacement = factory()
    assert asyncio.run(replacement.load_access_token(tokens["access_token"])) is None
    assert (
        asyncio.run(replacement.load_refresh_token(replacement.client, tokens["refresh_token"]))
        is None
    )
    assert asyncio.run(replacement.load_authorization_code(replacement.client, pending)) is None
    assert provider.epoch != replacement.epoch


def test_metadata_and_registration(setup):
    provider, browser, _, _, _ = setup
    metadata = browser.get("/.well-known/oauth-authorization-server").json()
    assert metadata["token_endpoint_auth_methods_supported"] == [
        "client_secret_post",
        "client_secret_basic",
        "none",
    ]
    assert metadata["code_challenge_methods_supported"] == ["S256"]
    assert metadata["registration_endpoint"] == BASE + "/register"
    resource = browser.get("/.well-known/oauth-protected-resource/mcp").json()
    assert resource["resource"] == provider.resource
    assert browser.post("/register", json={}).status_code == 400
    assert browser.post("/revoke").status_code == 404


@pytest.mark.parametrize("failure", ["oversize", "redirect", "exception", "bad_user", "bad_json"])
def test_upstream_failure_is_sanitized_and_consumes_state(setup, failure):
    _, _, factory, _, _ = setup

    def upstream(request):
        if failure == "oversize":
            return httpx.Response(200, content=b"x" * (oauth.MAX_RESPONSE_BYTES + 1))
        if failure == "redirect":
            return httpx.Response(302, headers={"location": "https://evil.example.test"})
        if failure == "exception":
            raise httpx.ConnectError("DO NOT LEAK invented-secret")
        if failure == "bad_json":
            return httpx.Response(200, content=b"not json DO NOT LEAK")
        if str(request.url) == oauth.GITHUB_TOKEN:
            return httpx.Response(200, json={"access_token": "invented-upstream-token"})
        return httpx.Response(200, json={"id": True})

    provider = factory(httpx.MockTransport(upstream))
    browser = TestClient(Starlette(routes=provider.routes), base_url=BASE, follow_redirects=False)
    started = begin(browser)
    state = parse_qs(urlsplit(started.headers["location"]).query)["state"][0]
    params = {"state": state, "code": "invented-upstream-code"}
    response = browser.get("/auth/callback", params=params)
    assert response.json() == {"error": "access_denied"}
    assert browser.get("/auth/callback", params=params).json() == {"error": "invalid_request"}


def test_expiry_cleanup_capacity_and_request_bounds(setup, monkeypatch):
    provider, browser, _, _, _ = setup
    code, _ = finish(browser, begin(browser))
    with provider._db() as db:
        db.execute("UPDATE records SET expires=0")
    assert exchange(browser, code).json()["error"] == "invalid_grant"
    monkeypatch.setattr(oauth, "MAX_ROWS", 1)
    assert begin(browser).status_code == 302
    assert begin(browser).status_code == 503
    with provider._db() as db:
        assert db.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 1
    response = browser.post(
        "/token",
        content=b"x" * (oauth.MAX_REQUEST_BYTES + 1),
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 400
    assert (
        browser.post(
            "/token",
            content="resource=a&resource=b",
            headers={"content-type": "application/x-www-form-urlencoded"},
        ).status_code
        == 400
    )


def test_expired_access_and_refresh_fail_closed(setup):
    provider, browser, _, _, _ = setup
    code, _ = finish(browser, begin(browser))
    tokens = exchange(browser, code).json()
    with provider._db() as db:
        db.execute("UPDATE records SET expires=0")
    assert asyncio.run(provider.load_access_token(tokens["access_token"])) is None
    assert refresh(browser, tokens["refresh_token"]).json()["error"] == "invalid_grant"


def test_pending_state_and_code_survive_reconstruction(setup):
    _, browser, factory, _, _ = setup
    started = begin(browser)
    second = TestClient(Starlette(routes=factory().routes), base_url=BASE, follow_redirects=False)
    second.cookies.update(browser.cookies)
    code, _ = finish(second, started)
    third = TestClient(Starlette(routes=factory().routes), base_url=BASE, follow_redirects=False)
    assert exchange(third, code).status_code == 200


def test_conflicting_and_malformed_basic_credentials_rejected(setup):
    _, browser, _, _, _ = setup
    data = {
        "resource": BASE + "/mcp",
        "grant_type": "authorization_code",
        "code": "invented",
        "code_verifier": VERIFIER,
    }
    for auth in ["Basic !!!", "Bearer invented", "Basic " + base64.b64encode(b"no-colon").decode()]:
        response = browser.post("/token", data=data, headers={"Authorization": auth})
        assert response.status_code == 401
        assert response.json() == {"error": "invalid_client"}
    data["client_secret"] = "invented-team-secret"
    auth = "Basic " + base64.b64encode(b"invented-team:invented-team-secret").decode()
    assert browser.post("/token", data=data, headers={"Authorization": auth}).status_code == 401


def test_streamed_upstream_limit_stops_reading(setup):
    _, _, factory, _, _ = setup
    seen = []

    class Chunks(httpx.AsyncByteStream):
        async def __aiter__(self):
            for number in range(100):
                seen.append(number)
                yield b"x" * 8192

    def upstream(request):
        assert request.headers["Accept-Encoding"] == "identity"
        return httpx.Response(200, stream=Chunks())

    provider = factory(httpx.MockTransport(upstream))
    browser = TestClient(Starlette(routes=provider.routes), base_url=BASE, follow_redirects=False)
    started = begin(browser)
    state = parse_qs(urlsplit(started.headers["location"]).query)["state"][0]
    response = browser.get("/auth/callback", params={"state": state, "code": "invented"})
    assert response.json() == {"error": "access_denied"}
    assert len(seen) == 9


def test_total_upstream_deadline(setup, monkeypatch):
    _, _, factory, _, _ = setup
    monkeypatch.setattr(oauth, "HTTP_TIMEOUT", 0.01)

    async def upstream(request):
        await asyncio.sleep(0.1)
        raise AssertionError("Deadline must cancel this transport")

    provider = factory(httpx.MockTransport(upstream))
    browser = TestClient(Starlette(routes=provider.routes), base_url=BASE, follow_redirects=False)
    started = begin(browser)
    state = parse_qs(urlsplit(started.headers["location"]).query)["state"][0]
    response = browser.get("/auth/callback", params={"state": state, "code": "invented"})
    assert response.json() == {"error": "access_denied"}
