"""Non-website Search Console properties must not block website discovery."""
import pytest

from google_seo_mcp.consumer_auth import _bounded_audit_payload, gsc_skipped_properties
from google_seo_mcp.google_accounts.models import GoogleAccountError
from google_seo_mcp.google_accounts.routing import GooglePropertyRouter
from tests.test_google_accounts_auth import ACCOUNTS, custody, wire, deadline  # noqa: F401
from tests.test_google_property_union import DOMAIN, URL, site
from tests.test_gsc_large_hosted import SITE, call, decoded, hosted  # noqa: F401

A, B = ACCOUNTS
PROFILE = 'sc-creator-profile:instagram.com/synthetic'


def profile(name=PROFILE, **extra):
    return {**site(name), 'platformProperty': {'platform': 'SYNTHETIC'}, **extra}


@pytest.mark.parametrize('account', ACCOUNTS)
def test_creator_profiles_are_skipped_and_websites_remain(wire, account):
    w, _, _, discovery, _ = wire
    w.sites[A], w.sites[B] = [site(URL)], [site(DOMAIN)]
    w.sites[account] = [profile(), *w.sites[account], profile(PROFILE + '2')]
    cell = [0]
    token = gsc_skipped_properties.set(cell)
    try:
        snapshot = discovery.discover('gsc', deadline())
    finally:
        gsc_skipped_properties.reset(token)
    assert snapshot.complete
    assert {m.property_id for m in snapshot.memberships} == {URL, DOMAIN}
    assert cell == [2]
    rows = discovery.list_rows('gsc', deadline())
    assert {r['site_url'] for r in rows} == {URL, DOMAIN}
    assert all(set(r) == {'site_url', 'permission_level', 'type'} for r in rows)


@pytest.mark.parametrize('name', ['android-app://com.synthetic.example/', 'sc-set:synthetic'])
def test_other_non_website_schemes_are_skipped(wire, name):
    w, _, _, discovery, _ = wire
    w.sites[A], w.sites[B] = [site(URL), {'siteUrl': name}], []
    snapshot = discovery.discover('gsc', deadline())
    assert snapshot.complete and [m.property_id for m in snapshot.memberships] == [URL]


def test_website_with_an_extra_field_is_kept_and_the_field_not_returned(wire):
    w, _, _, discovery, _ = wire
    w.sites[A], w.sites[B] = [{**site(URL), 'platformProperty': 'x'}], []
    rows = discovery.list_rows('gsc', deadline())
    assert rows == [{'site_url': URL, 'permission_level': 'siteOwner', 'type': 'url'}]


def test_skipped_profile_is_never_routable_but_its_website_is(wire):
    w, _, clients, discovery, _ = wire
    w.sites[A], w.sites[B] = [site(URL), profile()], []
    router = GooglePropertyRouter(clients, discovery)
    assert router.for_gsc(URL, deadline()).property_id == URL
    with pytest.raises(GoogleAccountError) as caught:
        router.for_gsc(PROFILE, deadline())
    assert caught.value.code == 'site_denied'


@pytest.mark.parametrize('entry', [
    {'siteUrl': URL}, {'permissionLevel': 'siteOwner'}, site(URL, 'unknownLevel'),
    site('sc-domain:bad domain'), site('https://user@synthetic.example/'), site('synthetic.example'),
    site(''), site(PROFILE + chr(10)), {'siteUrl': None, 'permissionLevel': 'siteOwner'}, 'text',
])
def test_malformed_website_entry_still_fails_closed(wire, entry):
    w, _, _, discovery, _ = wire
    w.sites[A], w.sites[B] = [site(DOMAIN), entry], []
    assert discovery.discover('gsc', deadline()).complete is False


def test_failed_account_still_fails_closed_beside_a_profile(wire):
    w, _, _, discovery, _ = wire
    w.sites[A], w.sites[B] = [site(URL), profile()], [site(DOMAIN)]
    w.fail.add((B, '*'))
    with pytest.raises(GoogleAccountError) as caught:
        discovery.list_rows('gsc', deadline())
    assert caught.value.code == 'agency_discovery_incomplete'


BASE = dict(request_id='a' * 32, consumer=None, tool='gsc_list_sites', outcome='success', duration_ms=1)


def test_audit_accepts_a_bounded_skip_count():
    assert _bounded_audit_payload({**BASE, 'skipped_properties': 2})['skipped_properties'] == 2
    assert 'skipped_properties' not in _bounded_audit_payload(BASE)


@pytest.mark.parametrize('bad', [0, -1, True, '2', 2.0, 10001, PROFILE])
def test_audit_rejects_any_other_skip_value(bad):
    assert _bounded_audit_payload({**BASE, 'skipped_properties': bad}) is None


@pytest.mark.parametrize('profiles', [0, 2])
def test_hosted_query_works_beside_profiles_and_the_audit_counts_them(hosted, profiles):
    manager, state, w, _, _, audits, _ = hosted
    w.sites[A] = [site(SITE), *(profile(PROFILE + str(i)) for i in range(profiles))]
    state.total = 3
    assert len(decoded(call(manager))['data']) == 3
    assert audits[-1]['outcome'] == 'success'
    assert audits[-1].get('skipped_properties', 0) == profiles
    assert PROFILE not in str(audits[-1])
    assert gsc_skipped_properties.get() is None
