"""P8 offline compatibility, method binding, admission auditing and privacy."""
import asyncio
import base64
import json
import logging
from urllib.parse import parse_qs, urlsplit

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

from google_seo_mcp import team_oauth as oauth
from google_seo_mcp.consumer_auth import (
    ConsumerKeyEdgeMiddleware, OAUTH_AUDIT_CODES, _bounded_audit_payload,
    _hosted_audit_message,
)
from tests.test_team_access import composition, rpc
from tests.test_team_oauth_provider import BASE, setup, begin, finish
from tests.test_oauth_dcr_allowlist import register, token_data

METHODS = ('none', 'client_secret_post', 'client_secret_basic')


def credentials(info, method=None, secret=None):
    method = method or info['token_endpoint_auth_method']
    secret = info.get('client_secret', '') if secret is None else secret
    if method == 'client_secret_basic':
        encoded = base64.b64encode((info['client_id'] + ':' + secret).encode()).decode()
        return {}, {'Authorization': 'Basic ' + encoded}
    fields = {'client_id': info['client_id']}
    if method == 'client_secret_post':
        fields['client_secret'] = secret
    return fields, {}


def redeem(browser, info, code, **kwargs):
    fields, headers = credentials(info, **kwargs)
    return browser.post('/token', data=token_data(code, fields) | {'scope': 'claudeai admin'}, headers=headers)


def rotate(browser, info, token, **kwargs):
    fields, headers = credentials(info, **kwargs)
    return browser.post('/token', data=dict(grant_type='refresh_token', refresh_token=token,
                        resource=BASE + '/mcp', scope='claudeai', **fields), headers=headers)


@pytest.mark.parametrize('method', METHODS)
def test_unknown_scopes_allowlisted_signin_reaches_actual_tools(composition, method):
    app, calls, _, _ = composition
    with TestClient(app, base_url=BASE, follow_redirects=False) as browser:
        result = register(browser, token_endpoint_auth_method=method, scope='claudeai admin')
        assert result.status_code == 201
        info = result.json()
        assert info['scope'] == 'mcp'
        assert info['token_endpoint_auth_method'] == method
        assert bool(info.get('client_secret')) == (method != 'none')
        code, _ = finish(browser, begin(browser, client_id=info['client_id'], scope='claudeai admin'))
        response = redeem(browser, info, code)
        assert response.status_code == 200
        tokens = response.json()
        assert tokens['scope'] == 'mcp'
        listed = rpc(browser, tokens['access_token'])
        assert listed.status_code == 200 and listed.json()['result']['tools']
        called = rpc(browser, tokens['access_token'], 'tools/call',
                     {'name': 'gsc_list_sites', 'arguments': {}})
        assert not called.json()['result'].get('isError')
        assert 'github:invented-person' in called.text
        refreshed = rotate(browser, info, tokens['refresh_token'])
        assert refreshed.status_code == 200 and refreshed.json()['scope'] == 'mcp'
        assert rpc(browser, refreshed.json()['access_token']).status_code == 200
        assert len(calls) == 2


@pytest.mark.parametrize('method', METHODS[1:])
def test_confidential_secret_method_binding_restart_and_hash_only(setup, method):
    provider, browser, factory, _, _ = setup
    info = register(browser, token_endpoint_auth_method=method, scope='claudeai').json()
    assert len(info['client_secret']) == 64
    cid, secret = info['client_id'], info['client_secret']
    reconstructed = factory()
    stored_client = asyncio.run(reconstructed.get_client(cid))
    assert stored_client.client_secret is None
    assert stored_client.token_endpoint_auth_method == method
    with provider._db() as db:
        payload = json.loads(db.execute("SELECT payload FROM records WHERE kind='client'").fetchone()[0])
    assert payload['client_secret_hash'] == provider._digest(secret)
    assert 'client_secret' not in payload
    assert len(json.dumps(payload).encode()) <= oauth.MAX_CLIENT_BYTES
    assert secret.encode() not in provider.db_path.read_bytes()
    assert cid.encode() not in provider.db_path.read_bytes()
    code, _ = finish(browser, begin(browser, client_id=cid))
    other_method = 'client_secret_post' if method == 'client_secret_basic' else 'client_secret_basic'
    for overrides in ({'method': 'none'}, {'secret': ''}, {'secret': 'invented-wrong'}, {'method': other_method}):
        assert redeem(browser, info, code, **overrides).status_code == 401
    fields, headers = credentials(info, method='client_secret_basic')
    assert browser.post('/token', data=token_data(code, {'client_id': cid, 'client_secret': secret}),
                        headers=headers).status_code == 401
    fields, headers = credentials(info, method='client_secret_basic')
    assert browser.post('/token', data=token_data(code, {'client_id': 'invented-mismatch'}),
                        headers=headers).status_code == 401
    # Failed authentication never consumes the authorization code or refresh token.
    browser = TestClient(Starlette(routes=reconstructed.routes), base_url=BASE)
    response = redeem(browser, info, code)
    assert response.status_code == 200
    token = response.json()['refresh_token']
    for overrides in ({'method': 'none'}, {'secret': ''}, {'secret': 'invented-wrong'}, {'method': other_method}):
        assert rotate(browser, info, token, **overrides).status_code == 401
    assert rotate(browser, info, token).status_code == 200
    assert rotate(browser, info, token).status_code == 400
    assert redeem(browser, info, code).status_code == 400
    assert secret.encode() not in provider.db_path.read_bytes()


@pytest.mark.parametrize('method', METHODS)
@pytest.mark.parametrize('composition', ['invented-other', None], indirect=True)
def test_nonlisted_and_empty_allowlist_refuse_every_client_type(composition, method):
    app, calls, _, _ = composition
    with TestClient(app, base_url=BASE, follow_redirects=False) as browser:
        info = register(browser, token_endpoint_auth_method=method).json()
        started = begin(browser, client_id=info['client_id'], scope='claudeai')
        state = parse_qs(urlsplit(started.headers['location']).query)['state'][0]
        denied = browser.get('/auth/callback', params={'state': state, 'code': 'invented-private-code'})
        assert denied.status_code == 401 and 'location' not in denied.headers
        with app.oauth_provider._db() as db:
            assert db.execute("SELECT COUNT(*) FROM records WHERE kind IN ('code','access','refresh')").fetchone()[0] == 0
        assert redeem(browser, info, 'invented-nonexistent').status_code == 400
        assert rpc(browser, 'invented-private-code').status_code == 401
    rows = [json.loads(line) for line in app._test_audit_stream.getvalue().splitlines()]
    assert any(r.get('route') == '/auth/callback' and r['code'] == 'oauth_access_denied' for r in rows)
    assert 'invented-person' not in app._test_audit_stream.getvalue()
    assert 'invented-private-code' not in app._test_audit_stream.getvalue()
    assert len(calls) == 2


@pytest.mark.parametrize('method', METHODS)
@pytest.mark.parametrize('redirect', [oauth.REDIRECT_URI + '/', oauth.REDIRECT_URI + '?extra=1',
                                     'https://other.example.test/callback',
                                     'https://CLAUDE.ai/api/mcp/auth_callback',
                                     'https://claude.ai:443/api/mcp/auth_callback'])
def test_redirect_refusal_for_each_method(setup, method, redirect):
    _, browser, _, _, calls = setup
    assert register(browser, token_endpoint_auth_method=method, redirect_uris=[redirect]).status_code == 400
    info = register(browser, token_endpoint_auth_method=method).json()
    assert begin(browser, client_id=info['client_id'], redirect_uri=redirect).status_code == 400
    code, _ = finish(browser, begin(browser, client_id=info['client_id']))
    fields, headers = credentials(info)
    assert browser.post('/token', data=token_data(code, fields) | {'redirect_uri': redirect}, headers=headers).status_code == 400
    assert redeem(browser, info, code).status_code == 200
    assert len(calls) == 2


def audit_rows(app):
    return [json.loads(line) for line in app._test_audit_stream.getvalue().splitlines()
            if '"route"' in line]


@pytest.mark.parametrize('route,method', [('/register', 'POST'), ('/authorize', 'GET'),
                                        ('/token', 'POST'), ('/auth/callback', 'GET')])
@pytest.mark.parametrize('failure', ['malformed', 'admission', 'oversize', 'method', 'outer',
                                    'headers', 'duplicate_authorization', 'stream', 'duplicates'])
def test_every_route_refusal_has_safe_reason_in_established_sink(composition, monkeypatch, route, method, failure):
    app, _, _, _ = composition
    sentinel = 'invented-private-payload-login-code-token'
    with TestClient(app, base_url=BASE, follow_redirects=False) as browser:
        kwargs = {}
        if failure == 'admission':
            kwargs['headers'] = {'Origin': 'https://untrusted.example.test/' + sentinel}
        elif failure == 'oversize':
            kwargs['headers'] = {'Content-Length': '16385'}
        elif failure == 'headers':
            kwargs['headers'] = {'X-Untrusted': sentinel * 1000}
        elif failure == 'duplicate_authorization':
            kwargs['headers'] = [('Authorization', sentinel), ('Authorization', sentinel)]
        elif failure == 'stream':
            kwargs['content'] = iter((b'x' * 16385,))
        elif failure == 'duplicates':
            kwargs['params'] = [('state', sentinel), ('state', sentinel)]
            if method == 'POST':
                kwargs['content'] = 'client_id=x&client_id=y'
                kwargs['headers'] = {'Content-Type': 'application/x-www-form-urlencoded'}
        elif failure == 'method':
            method = 'DELETE'
        elif failure == 'outer':
            async def fail(*args):
                raise RuntimeError(sentinel)
            monkeypatch.setattr(ConsumerKeyEdgeMiddleware, '_admit', fail)
            with pytest.raises(RuntimeError):
                browser.request(method, route)
        else:
            kwargs['params'] = {'client_id': sentinel, 'state': sentinel, 'code': sentinel}
            if method == 'POST':
                kwargs['content'] = sentinel
                kwargs['headers'] = {'content-type': 'application/json'}
        if failure != 'outer':
            response = browser.request(method, route, **kwargs)
            assert response.status_code >= 400
    rows = audit_rows(app)
    assert len(rows) == 1
    row = rows[0]
    assert row['route'] == route and row['code'] in OAUTH_AUDIT_CODES
    expected = {'admission': 'oauth_admission_denied', 'oversize': 'oauth_admission_denied',
                'method': 'oauth_method_not_allowed', 'outer': 'oauth_outer_error',
                'headers': 'oauth_admission_denied', 'duplicate_authorization': 'oauth_admission_denied',
                'stream': 'oauth_admission_denied'}
    if failure in expected:
        assert row['code'] == expected[failure]
    assert row['consumer'] is None and row['tool'] is None
    assert _bounded_audit_payload(row) == row
    assert sentinel not in app._test_audit_stream.getvalue()
    assert 'invented-person' not in app._test_audit_stream.getvalue()


@pytest.mark.parametrize('route', ['/register', '/authorize', '/token', '/auth/callback'])
def test_standalone_refusals_are_marked_and_private(setup, caplog, route):
    _, browser, _, _, _ = setup
    with caplog.at_level(logging.INFO, logger='google_seo_mcp.consumer_auth'):
        method = 'POST' if route in ('/register', '/token') else 'GET'
        result = browser.request(method, route)
    assert result.status_code >= 400
    records = [r for r in caplog.records if r.name == 'google_seo_mcp.consumer_auth']
    assert len(records) == 1
    row = json.loads(_hosted_audit_message(records[0]))
    assert row['route'] == route and row['code'] in OAUTH_AUDIT_CODES


def test_audit_schema_refuses_unbounded_route_reason_and_login():
    safe = dict(request_id='a' * 32, consumer=None, tool=None, outcome='denied', duration_ms=0,
                status=400, route='/register', code='oauth_invalid_client_metadata')
    assert _bounded_audit_payload(safe) == safe
    for update in ({'route': '/register?invented-secret'}, {'code': 'invented-secret'},
                   {'consumer': 'github:invented-person'}, {'tool': 'denied'}):
        assert _bounded_audit_payload(safe | update) is None


@pytest.mark.parametrize('scope', [[], {}, 42, True, 'x' * 5000])
def test_scope_normalization_does_not_bypass_metadata_bounds_or_types(setup, scope):
    _, browser, _, _, _ = setup
    assert register(browser, scope=scope).status_code == 400


@pytest.mark.parametrize('method', METHODS[1:])
def test_confidential_auth_refusals_never_log_credentials_or_codes(composition, method):
    app, _, _, _ = composition
    with TestClient(app, base_url=BASE, follow_redirects=False) as browser:
        info = register(browser, token_endpoint_auth_method=method).json()
        code, _ = finish(browser, begin(browser, client_id=info['client_id']))
        assert redeem(browser, info, code, secret='invented-private-wrong-secret').status_code == 401
        tokens = redeem(browser, info, code).json()
        assert rotate(browser, info, tokens['refresh_token'], secret='invented-private-wrong-secret').status_code == 401
    rows = audit_rows(app)
    assert len(rows) == 2
    assert all(row['route'] == '/token' and row['code'] == 'oauth_invalid_client' for row in rows)
    text = app._test_audit_stream.getvalue()
    for value in (info['client_id'], info['client_secret'], code, tokens['access_token'],
                  tokens['refresh_token'], 'invented-private-wrong-secret', 'invented-person'):
        assert value not in text


def test_omitted_method_stays_public_and_metadata_advertises_all_methods(setup):
    _, browser, _, _, _ = setup
    supported = browser.get('/.well-known/oauth-authorization-server').json()
    assert set(supported['token_endpoint_auth_methods_supported']) == set(METHODS)
    info = register(browser, scope='claudeai').json()
    assert info['token_endpoint_auth_method'] == 'none'
    assert not info.get('client_secret')
    code, _ = finish(browser, begin(browser, client_id=info['client_id'], scope='claudeai'))
    assert redeem(browser, info, code, method='client_secret_post', secret='invented-not-public').status_code == 401
    assert redeem(browser, info, code, method='client_secret_basic', secret='').status_code == 401
    assert redeem(browser, info, code).json()['scope'] == 'mcp'


@pytest.mark.parametrize('method', METHODS)
def test_each_dynamic_method_preserves_pkce_resource_client_binding(setup, method):
    _, browser, _, _, _ = setup
    info = register(browser, token_endpoint_auth_method=method).json()
    other = register(browser, token_endpoint_auth_method=method).json()
    assert begin(browser, client_id=info['client_id'], code_challenge_method='plain').status_code == 400
    assert begin(browser, client_id=info['client_id'], resource=BASE + '/other').status_code == 400
    code, _ = finish(browser, begin(browser, client_id=info['client_id']))
    fields, headers = credentials(info)
    for overrides in ({'code_verifier': 'w' * 64}, {'resource': BASE + '/other'},
                      {'code_verifier': ''}, {'resource': ''}):
        assert browser.post('/token', data=token_data(code, fields) | overrides, headers=headers).status_code == 400
    missing_redirect = token_data(code, fields)
    del missing_redirect['redirect_uri']
    assert browser.post('/token', data=missing_redirect, headers=headers).status_code == 400
    assert redeem(browser, other, code).status_code == 400
    assert redeem(browser, info, code).status_code == 200
