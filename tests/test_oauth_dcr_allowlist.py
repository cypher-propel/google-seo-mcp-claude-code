"""P7: SDK DCR and allowlist acceptance; all identities/providers are invented."""
import asyncio
import json
from urllib.parse import parse_qs, urlsplit

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

from google_seo_mcp import team_oauth as oauth
from google_seo_mcp.runtime_config import load_runtime_config, RuntimeConfigurationError
from tests.test_team_access import composition, rpc
from tests.test_team_oauth_provider import (
    BASE, VERIFIER, setup, begin, finish, exchange,
)


def register(browser, **updates):
    return browser.post('/register', json={
        'redirect_uris': [oauth.REDIRECT_URI],
        'grant_types': ['authorization_code', 'refresh_token'],
        'response_types': ['code'],
        **updates,
    })


def client_fields(browser, dynamic):
    if dynamic:
        result = register(browser)
        assert result.status_code == 201
        info = result.json()
        assert info['token_endpoint_auth_method'] == 'none'
        assert not info.get('client_secret')
        return {'client_id': info['client_id']}
    return {'client_id': 'invented-team', 'client_secret': 'invented-downstream-secret'}


def token_data(code, fields):
    return dict(grant_type='authorization_code', code=code,
                redirect_uri=oauth.REDIRECT_URI, code_verifier=VERIFIER,
                resource=BASE + '/mcp', **fields)


@pytest.mark.parametrize('dynamic', [False, True], ids=['team', 'dcr'])
def test_allowlisted_login_reaches_all_tools(composition, dynamic):
    app, calls, config, _ = composition
    assert config.github_allowed_logins == ('invented-person', 'invented-second')
    with TestClient(app, base_url=BASE, follow_redirects=False) as browser:
        fields = client_fields(browser, dynamic)
        code, _ = finish(browser, begin(browser, client_id=fields['client_id']))
        result = browser.post('/token', data=token_data(code, fields))
        assert result.status_code == 200
        tokens = result.json()
        names = lambda token: [t['name'] for t in rpc(browser, token).json()['result']['tools']]
        assert names(tokens['access_token']) == names('invented-bearer')
        result = rpc(browser, tokens['access_token'], 'tools/call',
                     {'name': 'gsc_list_sites', 'arguments': {}})
        assert result.status_code == 200
        assert not result.json()['result'].get('isError')
        assert 'github:invented-person' in result.text
        assert len(calls) == 2
        rotated = browser.post('/token', data=dict(
            grant_type='refresh_token', refresh_token=tokens['refresh_token'],
            resource=BASE + '/mcp', **fields))
        assert rotated.status_code == 200
        assert rotated.json()['refresh_token'] != tokens['refresh_token']


@pytest.mark.parametrize('composition', [None, '', 'invented-other', 'invented-person-extra'],
                         indirect=True, ids=['missing', 'empty', 'non-listed', 'not-prefix'])
@pytest.mark.parametrize('dynamic', [False, True], ids=['team', 'dcr'])
def test_denied_login_has_no_code_token_or_tools(composition, dynamic):
    app, calls, _, _ = composition
    with TestClient(app, base_url=BASE, follow_redirects=False) as browser:
        fields = client_fields(browser, dynamic)
        started = begin(browser, client_id=fields['client_id'])
        assert started.status_code == 302
        state = parse_qs(urlsplit(started.headers['location']).query)['state'][0]
        callback = browser.get('/auth/callback', params={'state': state, 'code': 'invented-upstream'})
        assert callback.status_code == 401
        assert callback.json() == {'error': 'access_denied'}
        assert 'location' not in callback.headers
        assert 'access_token' not in callback.text
        with app.oauth_provider._db() as db:
            assert db.execute("SELECT COUNT(*) FROM records WHERE kind IN ('code','access','refresh')").fetchone()[0] == 0
        assert browser.post('/token', data=token_data('invented-no-code', fields)).status_code == 400
        assert rpc(browser, 'invented-upstream').status_code == 401
        assert browser.get('/auth/callback', params={'state': state, 'code': 'invented-upstream'}).status_code == 400
        assert len(calls) == 2
    rows = [json.loads(line) for line in app._test_audit_stream.getvalue().splitlines()]
    assert not [row for row in rows if row['tool'] is not None]


@pytest.mark.parametrize('redirects', [
    [], ['https://other.example.test/callback'],
    [oauth.REDIRECT_URI, 'https://other.example.test/callback'],
    [oauth.REDIRECT_URI + '/'], [oauth.REDIRECT_URI + '?extra=1'],
    ['https://CLAUDE.ai/api/mcp/auth_callback'],
    ['http://claude.ai/api/mcp/auth_callback'],
])
def test_dcr_refuses_any_other_redirect(setup, redirects):
    provider, browser, _, _, calls = setup
    result = register(browser, redirect_uris=redirects)
    assert result.status_code == 400
    assert 'client_id' not in result.json()
    assert not calls
    with provider._db() as db:
        assert db.execute('SELECT COUNT(*) FROM records').fetchone()[0] == 0


def test_registration_durable_bounded_hash_only(setup, monkeypatch):
    provider, browser, factory, _, _ = setup
    response = register(browser)
    assert response.status_code == 201
    cid = response.json()['client_id']
    assert asyncio.run(factory().get_client(cid)).token_endpoint_auth_method == 'none'
    with provider._db() as db:
        row = db.execute("SELECT digest,payload FROM records WHERE kind='client'").fetchone()
        assert row[0] == provider._digest(cid)
        assert 'client_id' not in json.loads(row[1])
        assert len(row[1].encode()) <= oauth.MAX_CLIENT_BYTES
    assert cid.encode() not in provider.db_path.read_bytes()
    monkeypatch.setattr(oauth, 'MAX_CLIENTS', 1)
    assert register(browser).status_code == 400
    with provider._db() as db:
        db.execute("UPDATE records SET expires=0 WHERE kind='client'")
    assert asyncio.run(factory().get_client(cid)) is None
    assert register(browser).status_code == 201
    monkeypatch.setattr(oauth, 'MAX_CLIENTS', 1024)
    assert register(browser, client_name='x' * 4096).status_code == 400
    assert browser.post('/register', content=b'x' * 16385).status_code in (400, 413)
    assert browser.post('/register', content='{"redirect_uris":[],"redirect_uris":[]}').status_code == 400
    for auth in ('client_secret_post', 'client_secret_basic', 'private_key_jwt'):
        assert register(browser, token_endpoint_auth_method=auth).status_code == 400


def test_dcr_pkce_client_binding_replay_and_restart(setup):
    provider, browser, factory, _, _ = setup
    cid = register(browser).json()['client_id']
    other = register(browser).json()['client_id']
    code, _ = finish(browser, begin(browser, client_id=cid))
    data = token_data(code, {'client_id': cid})
    assert browser.post('/token', data=data | {'code_verifier': 'x' * 64}).status_code == 400
    assert browser.post('/token', data=data | {'client_id': other}).status_code == 400
    assert browser.post('/token', data=data | {'client_secret': ''}).status_code == 401
    assert browser.post('/token', data=data | {'resource': BASE + '/other'}).status_code == 400
    assert browser.post('/token', data=data | {'redirect_uri': 'https://other.example.test'}).status_code == 400
    new = TestClient(Starlette(routes=factory().routes), base_url=BASE)
    result = new.post('/token', data=data)
    assert result.status_code == 200
    tokens = result.json()
    assert new.post('/token', data=data).status_code == 400
    assert asyncio.run(factory().load_access_token(tokens['access_token'])).subject == 'github:invented-person'
    rdata = dict(grant_type='refresh_token', refresh_token=tokens['refresh_token'],
                 client_id=cid, resource=BASE + '/mcp')
    assert new.post('/token', data=rdata | {'client_id': other}).status_code == 400
    assert new.post('/token', data=rdata).status_code == 200
    assert new.post('/token', data=rdata).status_code == 400
    for value in (code, tokens['access_token'], tokens['refresh_token']):
        assert value.encode() not in provider.db_path.read_bytes()


def test_team_cannot_be_downgraded_and_allowlist_change_revokes(setup):
    provider, browser, _, _, _ = setup
    code, _ = finish(browser, begin(browser))
    assert exchange(browser, code, client_secret='wrong').status_code == 401
    assert browser.post('/token', data=token_data(code, {'client_id': 'invented-team'})).status_code == 401
    tokens = exchange(browser, code).json()
    replacement = oauth.TeamOAuthProvider(BASE, provider.db_path.parent.parent / 'github.json',
        provider.db_path.parent.parent / 'client.json', provider.db_path.parent,
        github_allowed_logins=())
    assert replacement.epoch != provider.epoch
    assert asyncio.run(replacement.load_access_token(tokens['access_token'])) is None
    assert asyncio.run(replacement.load_refresh_token(replacement.client, tokens['refresh_token'])) is None


def test_existing_long_team_client_id_remains_supported(setup):
    provider, _, _, client_file, _ = setup
    long_id = 'i' * 4096
    client_file.write_text(json.dumps({'client_id': long_id, 'client_secret': 'invented-secret'}))
    replacement = oauth.TeamOAuthProvider(BASE, client_file.with_name('github.json'),
        client_file, provider.db_path.parent, github_allowed_logins=('invented-person',))
    assert asyncio.run(replacement.get_client(long_id)) == replacement.client


@pytest.mark.parametrize('value', ['invented*', 'invented-person.example.test', 'invented_person', 'a' * 40])
def test_invalid_allowlist_configuration_refuses(value):
    with pytest.raises(RuntimeConfigurationError, match='invalid runtime configuration'):
        load_runtime_config([], {'GOOGLE_SEO_GITHUB_ALLOWED_LOGINS': value})
