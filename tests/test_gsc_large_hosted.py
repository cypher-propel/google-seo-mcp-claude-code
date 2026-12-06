"""P2 offline acceptance through real hosted handlers, router, SDK and transport."""
import json
from types import SimpleNamespace
from urllib.parse import urlsplit

import anyio
import pytest
from mcp.server.fastmcp.exceptions import ToolError

from google_seo_mcp import server
from google_seo_mcp.consumer_auth import _bounded_audit_payload
from google_seo_mcp.google_accounts import clients
from google_seo_mcp.google_accounts.models import GoogleAccountError
from google_seo_mcp.gsc.tools import analytics
from google_seo_mcp.gsc.analytics import query_search_analytics
from tests.test_google_accounts_auth import custody, wire, deadline

SITE = 'sc-domain:synthetic.example'
ARGS = dict(site_url=SITE, start_date='2026-01-01', end_date='2026-01-02')


@pytest.fixture
def hosted(wire, monkeypatch):
    w, loader, registry, discovery, router = wire
    w.sites['propel-dms'] = [{'siteUrl': SITE, 'permissionLevel': 'siteOwner'}]
    namespace = SimpleNamespace(router=router, clients=registry)
    monkeypatch.setattr(server.auth_module, 'is_hosted_production', lambda: True)
    monkeypatch.setattr(analytics, 'is_hosted_production', lambda: True)
    monkeypatch.setattr(server.auth_module, 'get_google_account_registry', lambda: namespace)
    monkeypatch.setattr(analytics, 'get_google_account_registry', lambda: namespace)
    # Do not load any real credential custody for unrelated providers.
    def absent(*args, **kwargs):
        raise RuntimeError('credentials_missing')
    monkeypatch.setattr(server.bing_auth.BingCredentialLoader, 'load', absent)
    monkeypatch.setattr(server.pagespeed_auth, 'load_hosted_key', absent)
    from google_seo_mcp import serp
    monkeypatch.setattr(serp, '_auth_header', absent)
    state = SimpleNamespace(total=30000, batches=[], reject=None, planted=None, compact=False,
                            after_batch=lambda: None, status=200)
    original = w.send
    def send(request, **kwargs):
        response = original(request, **kwargs)
        if urlsplit(request.url).path.endswith('/searchAnalytics/query'):
            response.status_code = state.status
            body = json.loads(request.body)
            state.batches.append((body['startRow'], body['rowLimit']))
            if state.reject:
                response._content = state.reject(body)
            else:
                rows = [dict(keys=['q!'] if state.compact else ['synthetic query ' + '.'.join(str(i)) + ' ordinary words! ' * 4],
                             clicks=1, impressions=200, ctr=0.01, position=5.0)
                        for i in range(body['startRow'], min(state.total, body['startRow'] + body['rowLimit']))]
                if state.planted and rows:
                    rows[-1]['keys'] = [state.planted]
                response._content = json.dumps({'rows': rows}).encode()
            state.after_batch()
        return response
    monkeypatch.setattr(w, 'send', send)
    audits = []
    def audit(logger, payload):
        safe = _bounded_audit_payload(payload)
        assert safe is not None
        audits.append(safe)
    monkeypatch.setattr(server, 'emit_hosted_audit', audit)
    manager = server.PolicyToolManager(server.ProductionToolPolicy())
    manager.add_tool(analytics.search_analytics, name='gsc_search_analytics')
    return manager, state, w, registry, router, audits, loader


def call(manager, name='gsc_search_analytics', arguments=None, convert=True):
    async def run():
        return await manager.call_tool(name, ARGS if arguments is None else arguments,
                                       convert_result=convert)
    return anyio.run(run)


def decoded(result):
    # SDK output is (unstructured TextContent[], structured dict) on current MCP.
    if isinstance(result, tuple):
        return result[1]
    if isinstance(result, list):
        return json.loads(result[0].text)
    return result


def test_ac_11_1_real_hosted_25000(hosted):
    manager, state, w, registry, router, audits, loader = hosted
    result = decoded(call(manager, arguments={**ARGS, 'row_limit': 25000}))
    assert len(result['data']) == 25000
    assert result['data'][0]['keys'][0].startswith('synthetic query 0 ')
    assert result['data'][-1]['keys'][0].startswith('synthetic query 2.4.9.9.9 ')
    assert state.batches == [(i, 5000) for i in range(0, 25000, 5000)]
    assert len(json.dumps(result)) > 2097152
    assert result['_meta']['next_start_row'] == 25000
    assert audits[-1]['google_requests'] == len(w.calls)
    assert audits[-1]['outcome'] == 'success' and audits[-1]['code'] is None
    assert clients.gsc_paging_used.get() is None
    assert clients.google_request_count.get() is None


@pytest.mark.parametrize('total,expected', [(60000, 60000), (300000, 250000)])
def test_ac_11_2_internal_fetch_all_real_hosted(hosted, total, expected):
    manager, state, w, registry, router, audits, loader = hosted
    state.total = total
    state.compact = True
    from google_seo_mcp.gsc.tools.intelligence import quick_wins
    manager.add_tool(quick_wins, name='gsc_quick_wins')
    rows = decoded(call(manager, name='gsc_quick_wins',
                        arguments={'site_url': SITE, 'top_n': 250000}))
    rows = rows['data']
    assert len(rows) == expected
    assert all(row['clicks'] == 1 for row in rows)
    assert all(row['query'] == 'q!' for row in rows)
    assert max(limit for _, limit in state.batches) == 5000
    assert state.batches[-1][0] == (expected if total == expected else expected-5000)
    assert audits[-1]['google_requests'] == len(w.calls)


@pytest.mark.parametrize('value', [-1, 1.5, True, '10', None])
@pytest.mark.parametrize('argument', ['start_row', 'row_limit'])
def test_hosted_strict_arguments_before_routing(hosted, argument, value):
    manager, state, w, registry, router, audits, loader = hosted
    with pytest.raises(ToolError, match='^invalid_tool_arguments$'):
        call(manager, arguments={**ARGS, argument: value})
    assert not w.calls
    assert audits[-1]['code'] == 'invalid_tool_arguments'
    assert audits[-1]['google_requests'] == 0


@pytest.mark.parametrize('kind', ['transport', 'count'])
def test_ac_4_1_4_2_hosted_size_errors_and_shrinking(hosted, kind):
    manager, state, w, registry, router, audits, loader = hosted
    state.reject = lambda body: (b' ' * 2097153 if kind == 'transport'
                                 else json.dumps({'rows': [None] * 100000}).encode())
    with pytest.raises(ToolError, match='^response_too_large$'):
        call(manager, arguments={**ARGS, 'row_limit': 25000})
    assert state.batches == [(0, n) for n in [5000, 2500, 1250, 625, 500]]
    assert audits[-1]['code'] == 'response_too_large'
    assert audits[-1]['google_requests'] == len(w.calls)


@pytest.mark.parametrize('code', ['site_denied', 'deadline_exceeded', 'agency_discovery_incomplete'])
def test_safe_errors_cross_all_hosted_boundaries(hosted, monkeypatch, code):
    manager, state, w, registry, router, audits, loader = hosted
    def fail(*args):
        raise GoogleAccountError(code)
    monkeypatch.setattr(router, 'for_gsc', fail)
    with pytest.raises(ToolError, match=f'^{code}$'):
        call(manager)
    assert audits[-1]['code'] == code
    assert not state.batches


def test_actual_unreadable_property_is_site_denied(hosted):
    manager, state, w, registry, router, audits, loader = hosted
    w.sites['propel-dms'] = []
    with pytest.raises(ToolError, match='^site_denied$'):
        call(manager)
    assert not state.batches


def test_actual_incomplete_discovery_keeps_code(hosted):
    manager, state, w, registry, router, audits, loader = hosted
    w.fail.add(('propel-dms', '*'))
    with pytest.raises(ToolError, match='^agency_discovery_incomplete$'):
        call(manager)
    assert not state.batches


def test_google_property_denial_after_discovery_keeps_site_denied(hosted):
    manager, state, w, registry, router, audits, loader = hosted
    state.status = 403
    state.reject = lambda body: b'{"error":{"code":403,"message":"synthetic denied"}}'
    with pytest.raises(ToolError, match='^site_denied$'):
        call(manager)
    assert state.batches == [(0, 1000)]


def test_ac_5_3_cumulative_sixty_second_deadline_no_partial_rows(hosted, monkeypatch):
    manager, state, w, registry, router, audits, loader = hosted
    import time
    original = time.monotonic
    elapsed = [0]
    monkeypatch.setattr(time, 'monotonic', lambda: original() + elapsed[0])
    def advance():
        if len(state.batches) == 2:
            elapsed[0] = 61
    state.after_batch = advance
    with pytest.raises(ToolError, match='^deadline_exceeded$'):
        call(manager, arguments={**ARGS, 'row_limit': 25000})
    assert state.batches == [(0, 5000), (5000, 5000)]
    assert audits[-1]['code'] == 'deadline_exceeded'


@pytest.mark.parametrize('payload', [{'rows': [None]}, {'rows': 'bad'}])
def test_shape_rejection_never_shrinks(hosted, payload):
    manager, state, w, registry, router, audits, loader = hosted
    state.reject = lambda body: json.dumps(payload).encode()
    with pytest.raises(ToolError, match='^agency_discovery_incomplete$'):
        call(manager, arguments={**ARGS, 'row_limit': 25000})
    assert state.batches == [(0, 5000)]


def test_depth_rejection_never_shrinks(hosted):
    manager, state, w, registry, router, audits, loader = hosted
    nested = None
    for _ in range(65):
        nested = [nested]
    state.reject = lambda body: json.dumps({'rows': [{'keys': nested}]}).encode()
    with pytest.raises(ToolError, match='^agency_discovery_incomplete$'):
        call(manager, arguments={**ARGS, 'row_limit': 25000})
    assert state.batches == [(0, 5000)]


def test_hosted_deadline_is_sixty_seconds(hosted, monkeypatch):
    manager, state, w, registry, router, audits, loader = hosted
    import time
    observed = []
    class Router:
        def for_gsc(self, site, deadline):
            observed.append(deadline.end - time.monotonic())
            raise GoogleAccountError('site_denied')
    monkeypatch.setattr(analytics, 'get_google_account_registry',
                        lambda: SimpleNamespace(router=Router()))
    with pytest.raises(ToolError, match='^site_denied$'):
        call(manager)
    assert 59.9 < observed[0] <= 60.0


def test_ac_11_3_batch_credential_reflection_not_retried(hosted):
    manager, state, w, registry, router, audits, loader = hosted
    state.planted = loader.load_accounts()[0].refresh_token.get_secret_value()
    with pytest.raises(ToolError, match='^agency_discovery_incomplete$'):
        call(manager, arguments={**ARGS, 'row_limit': 25000})
    assert len(state.batches) == 1


def test_ac_11_5_other_provider_whole_result_unchanged(hosted):
    manager, state, w, registry, router, audits, loader = hosted
    from tests.test_google_property_union import page
    w.pages['propel-dms'] = [page([123])]
    executor = router.for_ga4('123', deadline())
    def ordinary():
        return executor.execute(lambda sdk: [None] * 100000)
    manager.add_tool(ordinary, name='ga4_query')
    with pytest.raises(ToolError, match='^response_too_large$'):
        call(manager, name='ga4_query', arguments={})


def test_description_and_schema(hosted):
    manager, *_ = hosted
    tool = manager.get_tool('gsc_search_analytics')
    assert tool.parameters['properties']['start_row'] == {'default': 0, 'title': 'Start Row', 'type': 'integer'}
    from google_seo_mcp.guardrails import GUARDRAIL_SUFFIX
    expected = '''Search Analytics query. Rows are sorted by clicks, highest first.

    Args:
        site_url: Property exactly as gsc_list_sites returns it.
        start_date / end_date: YYYY-MM-DD.
        dimensions: e.g. ["query"], ["page"], ["query","page"], ["country"], ["device"].
        row_limit: Rows per call, 1-25000 (default 1000).
        start_row: Rows to skip (default 0). For more rows, repeat the call
            with start_row = _meta.next_start_row until it is null.
        search_type: "web" | "image" | "video" | "news".
        country: ISO-3166 alpha-3 filter, e.g. "esp". Lowercased automatically.
        device: "DESKTOP" | "MOBILE" | "TABLET".

    Google returns at most 50,000 rows a day per search type and omits some
    rows for privacy. For the fullest data, query one day at a time.
    response_too_large: lower row_limit or narrow the dates.'''
    assert tool.description.rstrip() == (expected + GUARDRAIL_SUFFIX).rstrip()


@pytest.mark.parametrize('field,value', [('code','raw provider detail'), ('code',1),
    ('google_requests',True), ('google_requests',-1), ('google_requests','5')])
def test_audit_rejects_unsafe_new_fields(field, value):
    payload = dict(request_id='a'*32, consumer=None, tool='gsc_search_analytics',
                   outcome='error', duration_ms=1, code='response_too_large', google_requests=5)
    payload[field] = value
    assert _bounded_audit_payload(payload) is None
