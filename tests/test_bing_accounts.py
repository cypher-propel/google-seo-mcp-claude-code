import json
from pathlib import Path
from types import SimpleNamespace
import httpx
import pytest
from google_seo_mcp.bing import auth, client
from google_seo_mcp.bing.models import BingToolRequest
from google_seo_mcp.runtime_config import load_runtime_config, RuntimeConfigurationError

KEYS = ('fake-primary-key-abc123', 'fake-secondary-key-def456', 'fake-third-key-ghi789', 'fake-fourth-key-jkl012')
SITE = 'https://example.com/'
OTHER = 'https://other.example.com/'

@pytest.fixture(autouse=True)
def setup(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    paths = []
    for index, key in enumerate(KEYS):
        path = tmp_path / f'key-{index}.json'
        path.write_text(json.dumps({'version': 1, 'api_key': key}))
        path.chmod(0o600)
        paths.append(path)
    auth.configure_bing_auth(SimpleNamespace(bing_credentials_file=paths[0], bing_additional_credentials_files=tuple(paths[1:2])))
    monkeypatch.setattr(client, '_GLOBAL', client._Admission())
    return paths

def run(handler, operation='GetUserSites', site=None):
    request = BingToolRequest(operation=operation, site_url=site)
    return client.BingReadClient(transport=httpx.MockTransport(handler)).read(operation, request)

def row(url=SITE, verified=True):
    return {'Url': url, 'IsVerified': verified}

@pytest.mark.parametrize('primary_verified', [True, False])
def test_verified_route_and_merge(primary_verified):
    calls = []
    def handler(request):
        key = request.url.params['apikey']
        calls.append((request.url.path.rsplit('/', 1)[-1], key))
        assert len(request.url.params.get_list('apikey')) == 1
        if calls[-1][0] == 'GetUserSites':
            return httpx.Response(200, json={'d': [row(verified=primary_verified if key == KEYS[0] else True)]})
        assert key == KEYS[0 if primary_verified else 1]
        return httpx.Response(200, json={'d': []})
    result = run(handler, 'GetQueryStats', SITE)
    assert result.error is None, result
    assert len(calls) == 3
    client._GLOBAL = client._Admission()
    listing = run(handler)
    assert listing.error is None
    assert [(r.url, r.account) for r in listing.records] == [(SITE, 'account_1' if primary_verified else 'account_2')]

@pytest.mark.parametrize('failed_index', [0, 1])
@pytest.mark.parametrize('failure', [403, 429, 'timeout', 400, 'json_fault'])
def test_partial_failure(failed_index, failure):
    def handler(request):
        key = request.url.params['apikey']
        if key == KEYS[failed_index]:
            if failure == 'timeout':
                raise httpx.ReadTimeout('fake timeout')
            if failure == 'json_fault':
                return httpx.Response(200, json={'d': {'ErrorCode': 'InvalidApiKey', 'Message': 'untrusted'}})
            return httpx.Response(failure, json={})
        return httpx.Response(200, json={'d': [row()] if request.url.path.endswith('GetUserSites') else []})
    listing = run(handler)
    code = {403:'access_denied',429:'rate_limited','timeout':'timeout',400:'provider_error','json_fault':'provider_error'}[failure]
    assert listing.error is None, listing
    assert f'account_{failed_index + 1}_{code}' in listing.warnings
    client._GLOBAL = client._Admission()
    assert run(handler, 'GetQueryStats', SITE).error is None
    client._GLOBAL = client._Admission()
    assert run(handler, 'GetQueryStats', OTHER).error.code == code

@pytest.mark.parametrize('which_key', [0, 1])
@pytest.mark.parametrize('location', ['body', 'header', 'ignored'])
def test_cross_key_reflection(which_key, location):
    def handler(request):
        body, headers = {'d': [row()]}, {}
        if location == 'body':
            return httpx.Response(200, text=KEYS[which_key])
        if location == 'header':
            headers['X-Fake'] = KEYS[which_key]
        else:
            body['ignored'] = KEYS[which_key]
        return httpx.Response(200, json=body, headers=headers)
    assert run(handler).error.code == 'credential_reflection'

def test_additional_mutation(setup):
    assert auth.bing_credentials_state() == 'available'
    setup[1].write_text(json.dumps({'version': 1, 'api_key': 'fake-replaced-key'}))
    assert auth.bing_credentials_state() == 'invalid'
    assert run(lambda _: pytest.fail('no upstream allowed')).error.code == 'credentials_invalid'

def test_aggregate_state(setup):
    setup[1].unlink()
    assert auth.bing_credentials_state() == 'pending'
    setup[0].chmod(0o666)
    assert auth.bing_credentials_state() == 'invalid'

@pytest.mark.parametrize('text', ['/a,/b,/c,/d', '/a,,/b', '/a,', 'relative', '/a,/a'])
def test_bad_config(text):
    with pytest.raises(RuntimeConfigurationError):
        load_runtime_config([], {'GOOGLE_SEO_BING_ADDITIONAL_CREDENTIALS_FILES': text})

def test_all_failures_have_safe_account_warnings():
    result = run(lambda request: httpx.Response(403 if request.url.params['apikey'] == KEYS[0] else 429, json={}))
    assert result.error.code == 'access_denied'
    assert {'account_1_access_denied', 'account_2_rate_limited'} <= set(result.warnings)


def test_account_budget_cancellation_composition():
    parent = client._Budget(client.time.monotonic)
    first, second = client._AccountBudget(parent), client._AccountBudget(parent)
    assert first.lock is second.lock is parent.lock
    first.cancel()
    assert first.remaining() == 0
    assert second.remaining() > 0
    gate = client._Attempt(second, 10)
    parent.cancel()
    with pytest.raises(client._Stop, match='timeout'):
        gate.check()


@pytest.mark.parametrize('bad', ['not-json', '{"version":2,"api_key":"fake"}'])
def test_invalid_additional_file_fails_closed(setup, bad):
    setup[1].write_text(bad)
    assert auth.bing_credentials_state() == 'invalid'
    assert run(lambda _: pytest.fail('no upstream allowed')).error.code == 'credentials_invalid'


def test_healthy_empty_inventory_with_failed_account():
    def handler(request):
        return httpx.Response(200, json={'d': []}) if request.url.params['apikey'] == KEYS[0] else httpx.Response(403, json={})
    result = run(handler)
    assert result.status == 'empty' and result.error is None
    assert 'account_2_access_denied' in result.warnings


def test_disjoint_merge_and_private_labels(setup):
    def handler(request):
        index = KEYS.index(request.url.params['apikey'])
        return httpx.Response(200, json={'d': [row(SITE if index == 0 else OTHER)]})
    result = run(handler)
    assert {(r.url, r.account) for r in result.records} == {(SITE, 'account_1'), (OTHER, 'account_2')}
    labels = json.dumps([r.account for r in result.records])
    assert all(key not in labels for key in KEYS)
    assert all(str(path) not in labels for path in setup)
    with pytest.raises(Exception):
        type(result.records[0]).model_validate({'Url':SITE, 'IsVerified':True, 'account':str(setup[0])})


def test_valid_config_preserves_order_and_hides_paths():
    config = load_runtime_config([], {'GOOGLE_SEO_BING_ADDITIONAL_CREDENTIALS_FILES':' /b/key.json, /a/key.json '})
    assert config.bing_additional_credentials_files == (Path('/b/key.json'), Path('/a/key.json'))
    assert '/b/key.json' not in repr(config)


def test_four_accounts(setup):
    auth.configure_bing_auth(SimpleNamespace(bing_credentials_file=setup[0], bing_additional_credentials_files=tuple(setup[1:])))
    seen = []
    def handler(request):
        index = KEYS.index(request.url.params['apikey'])
        seen.append(index)
        return httpx.Response(200, json={'d': [row(f'https://account{index + 1}.example.com/')]})
    result = run(handler)
    assert result.error is None, result
    assert [r.account for r in result.records] == ['account_1','account_2','account_3','account_4']
    assert seen == [0,1,2,3]