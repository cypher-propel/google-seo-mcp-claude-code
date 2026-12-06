"""Offline large-GSC contracts, with the real router/SDK/guarded transport."""
import base64
import json
from types import SimpleNamespace
from urllib.parse import quote

import pytest
import requests
import anyio

from google_seo_mcp.google_accounts import clients
from google_seo_mcp.google_accounts.models import (
    GoogleAccountError, validate_google_wire, validate_gsc_assembled_rows,
)
from tests.test_google_accounts_auth import custody, wire, deadline


def error_code(function, code):
    with pytest.raises(GoogleAccountError) as caught:
        function()
    assert caught.value.code == code
    assert str(caught.value) == code
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None


@pytest.mark.parametrize('value', [[None] * 100000, 'x' * 2097153,
                                   {'x' * 2097153: None}, 'é' * 1048577])
def test_wire_size_count_only(value):
    error_code(lambda: validate_google_wire(value), 'response_too_large')


def test_wire_exact_limits():
    assert len(validate_google_wire([None] * 99999)) == 99999
    assert len(validate_google_wire('x' * 2097152)) == 2097152


@pytest.mark.parametrize('value', [(1,), {1: 'value'}, float('nan'), 1 << 65, object()])
def test_wire_other_failures(value):
    error_code(lambda: validate_google_wire(value), 'agency_discovery_incomplete')


def test_depth_and_cycles_unchanged():
    value = None
    for _ in range(64):
        value = [value]
    assert validate_google_wire(value) == value
    error_code(lambda: validate_google_wire([value]), 'agency_discovery_incomplete')
    cycle = []
    cycle.append(cycle)
    error_code(lambda: validate_google_wire(cycle), 'agency_discovery_incomplete')
    error_code(lambda: validate_gsc_assembled_rows([{'x': value}]), 'agency_discovery_incomplete')


def test_context_is_removed_even_inside_exception_handler():
    try:
        raise RuntimeError('synthetic private detail')
    except RuntimeError:
        error_code(lambda: validate_google_wire(object()), 'agency_discovery_incomplete')


@pytest.mark.parametrize('cap', [25000, 250000])
def test_assembled_cap_not_aggregate_wire_budget(cap):
    rows = [{'keys': ['a synthetic query ' * 10], 'clicks': 1, 'impressions': 2,
             'ctr': 0.5, 'position': 3.0}] * cap
    assert validate_gsc_assembled_rows(rows, max_rows=cap) is rows
    error_code(lambda: validate_gsc_assembled_rows(rows + [{}], max_rows=cap), 'response_too_large')


@pytest.mark.parametrize('cap', [True, 0, 50000, 25000.0, '25000', None])
def test_assembled_cap_is_exact_approved_integer(cap):
    error_code(lambda: validate_gsc_assembled_rows([], max_rows=cap), 'invalid_tool_arguments')


@pytest.mark.parametrize('rows', [(), [1], [None], [{'x': object()}], [{'x': float('inf')}], [{1: 2}]])
def test_assembled_types(rows):
    error_code(lambda: validate_gsc_assembled_rows(rows), 'agency_discovery_incomplete')


@pytest.mark.parametrize('encoding', ['raw', 'hex', 'base64', 'percent', 'unicode', 'html', 'nested'])
def test_long_output_reflection_crosses_piece_boundary(encoding):
    secret = 'synthetic-sensitive-credential-529'
    credential = SimpleNamespace(client_secret=secret, refresh_token=None, token=None)
    encoded = {
        'raw': secret,
        'hex': secret.encode().hex(),
        'base64': base64.b64encode(secret.encode()).decode(),
        'percent': ''.join('%%%02x' % b for b in secret.encode()),
        'unicode': ''.join('\\u%04x' % ord(c) for c in secret),
        'html': ''.join('&#%d;' % ord(c) for c in secret),
        'nested': quote(base64.b64encode(secret.encode()).decode(), safe=''),
    }[encoding]
    text = ' ' * (2097152 - len(encoded)//2) + encoded + ' ' * 1048576
    with pytest.raises(GoogleAccountError, match='agency_discovery_incomplete'):
        clients._private_gsc_output(text, credential)


def test_long_output_admitted_only_by_gsc_scanner():
    credential = SimpleNamespace(client_secret='synthetic-secret-529', refresh_token=None, token=None)
    text = 'ordinary text! ' * 170000
    clients._private_gsc_output(text, credential)
    with pytest.raises(GoogleAccountError):
        clients._private(text, credential)


def test_long_single_lexical_origin_is_scanned_not_size_refused():
    credential = SimpleNamespace(client_secret='synthetic-sensitive-529', refresh_token=None, token=None)
    clients._private_gsc_output('x' * 2097153, credential)


def test_large_base64_origin_retains_truncated_piece_alignment():
    secret = 'synthetic-sensitive-credential-529'
    credential = SimpleNamespace(client_secret=secret, refresh_token=None, token=None)
    padding = 1048577
    encoded = base64.b64encode((' ' * padding + secret + ' ' * 3145728).encode()).decode()
    assert base64.b64encode(secret.encode()).decode().rstrip('=') not in encoded
    # Three characters before the origin make the first full piece end with
    # an invalid one-character base64 tail. The credential is not in the last
    # piece; the scanner must still decode its earlier bounded piece.
    with pytest.raises(GoogleAccountError, match='agency_discovery_incomplete'):
        clients._private_gsc_output('!!!' + encoded, credential)


@pytest.mark.parametrize('row_count,cap', [(25000, 25000), (60000, 250000), (250000, 250000)])
def test_real_executor_assembled_and_native_thread_context(wire, row_count, cap):
    w, loader, registry, discovery, router = wire
    w.sites['propel-dms'] = [{'siteUrl': 'sc-domain:synthetic.example', 'permissionLevel': 'siteOwner'}]
    count, used = [0], [False]
    ct = clients.google_request_count.set(count)
    ut = clients.gsc_paging_used.set(used)
    try:
        executor = router.for_gsc('sc-domain:synthetic.example', deadline())
        rows = [{'keys': ['synthetic query ' * 10], 'clicks': 1, 'impressions': 2,
                 'ctr': 0.5, 'position': 3.0}] * row_count
        async def invoke():
            return await anyio.to_thread.run_sync(
                lambda: clients.execute_gsc_paging(executor, lambda sdk: rows, max_rows=cap))
        assert anyio.run(invoke) is rows
        assert used == [True]
        assert count[0] == len(w.calls) and count[0] > 0
        # An ordinary result retains the aggregate boundary on the same registry.
        error_code(lambda: executor.execute(lambda sdk: rows), 'response_too_large')
    finally:
        clients.gsc_paging_used.reset(ut)
        clients.google_request_count.reset(ct)


@pytest.mark.parametrize('location', ['keys', 'nested', 'dict_key'])
def test_assembled_reflection_in_late_row(wire, location):
    w, loader, registry, discovery, router = wire
    w.sites['propel-dms'] = [{'siteUrl': 'sc-domain:synthetic.example', 'permissionLevel': 'siteOwner'}]
    executor = router.for_gsc('sc-domain:synthetic.example', deadline())
    secret = loader.load_accounts()[0].refresh_token.get_secret_value()
    planted = {'keys': [secret]} if location == 'keys' else (
        {'nested': {'x': [secret]}} if location == 'nested' else {secret: None})
    rows = [{'keys': ['ordinary query']}] * 24999 + [planted]
    error_code(lambda: clients.execute_gsc_paging(executor, lambda sdk: rows),
               'agency_discovery_incomplete')


def test_paging_fresh_membership_still_denies(wire):
    w, loader, registry, discovery, router = wire
    w.sites['propel-dms'] = [{'siteUrl': 'sc-domain:synthetic.example', 'permissionLevel': 'siteOwner'}]
    executor = router.for_gsc('sc-domain:synthetic.example', deadline())
    w.sites['propel-dms'] = []
    error_code(lambda: clients.execute_gsc_paging(executor, lambda sdk: pytest.fail('denied callback')),
               'site_denied')


def test_paging_wrong_provider_and_cap_do_not_execute():
    class Executor:
        provider = 'ga4'
        def execute(self, operation):
            pytest.fail('must reject before execute')
    with pytest.raises(GoogleAccountError, match='site_denied'):
        clients.execute_gsc_paging(Executor(), lambda sdk: [])
    Executor.provider = 'gsc'
    with pytest.raises(GoogleAccountError, match='invalid_tool_arguments'):
        clients.execute_gsc_paging(Executor(), lambda sdk: [], max_rows=True)


def test_transport_oversize_counted(monkeypatch):
    def send(self, request, **kwargs):
        response = requests.Response()
        response.status_code = 200
        response._content = b' ' * 2097153
        response._content_consumed = True
        response.raw = None
        return response
    monkeypatch.setattr(requests.Session, 'send', send)
    count = [0]
    token = clients.google_request_count.set(count)
    try:
        with clients._Session(lambda: 1) as session:
            with pytest.raises(GoogleAccountError, match='response_too_large'):
                session.get('https://www.googleapis.com/webmasters/v3/sites')
            assert count == [1]
            with pytest.raises(GoogleAccountError):
                session.get('https://synthetic.invalid/')
            assert count == [1]
    finally:
        clients.google_request_count.reset(token)
