"""Offline FR-1/2/3 paging acceptance and narrow assembled-path contracts."""
from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

from google_seo_mcp.google_accounts.models import GoogleAccountError
from google_seo_mcp.guardrails import GUARDRAIL_SUFFIX
from google_seo_mcp.gsc.analytics import query_search_analytics
from google_seo_mcp.gsc.tools import analytics as tools

SITE = "sc-domain:example.test"
DATES = ("2026-11-01", "2026-11-28")


class FakeGsc:
    def __init__(self, total, reject_above=None, error=None):
        self.total = total
        self.reject_above = reject_above
        self.error = error
        self.calls = []

    def searchanalytics(self):
        return self

    def query(self, *, siteUrl, body):
        assert siteUrl == SITE
        body = dict(body)
        self.calls.append(body)

        def execute():
            if self.error:
                raise self.error
            if self.reject_above is not None and body["rowLimit"] > self.reject_above:
                raise GoogleAccountError("response_too_large")
            return {"rows": [
                {"keys": [str(i)], "clicks": i, "impressions": i + 1,
                 "ctr": 0.1, "position": 1.0}
                for i in range(body["startRow"], min(self.total, body["startRow"] + body["rowLimit"]))
            ]}
        return SimpleNamespace(execute=execute)


def run(client, **kwargs):
    return query_search_analytics(client, SITE, *DATES, **kwargs)


def indices(rows):
    return [int(row["keys"][0]) for row in rows]


def requests(client):
    return [(body["startRow"], body["rowLimit"]) for body in client.calls]


def test_ac_1_1_five_ordered_batches():
    client = FakeGsc(30_000)
    rows = run(client, row_limit=25_000, start_row=0)
    assert type(rows) is list
    assert indices(rows) == list(range(25_000))
    assert requests(client) == [(i, 5000) for i in range(0, 25_000, 5000)]


def test_ac_1_2_short_first_batch():
    client = FakeGsc(1200)
    assert indices(run(client)) == list(range(1200))
    assert requests(client) == [(0, 5000)]


def test_ac_1_3_exact_multiple_stops_at_empty():
    client = FakeGsc(10_000)
    assert indices(run(client)) == list(range(10_000))
    assert requests(client) == [(0, 5000), (5000, 5000), (10_000, 5000)]


@pytest.mark.parametrize("total,expected,calls", [(60_000, 60_000, 13), (300_000, 250_000, 50)])
def test_ac_1_4_fetch_all_and_cap(total, expected, calls):
    client = FakeGsc(total)
    assert indices(run(client, fetch_all=True, row_limit=1000)) == list(range(expected))
    assert requests(client) == [(i * 5000, 5000) for i in range(calls)]


def test_fetch_all_cap_counts_returned_rows_not_absolute_offset():
    client = FakeGsc(400_000)
    assert indices(run(client, fetch_all=True, start_row=30_000)) == list(range(30_000, 280_000))
    assert len(client.calls) == 50


def test_ac_2_1_shrink_keeps_offset_and_order():
    client = FakeGsc(10_000, reject_above=2500)
    assert indices(run(client, row_limit=10_000)) == list(range(10_000))
    assert requests(client) == [(0, 5000), (0, 2500), (2500, 2500), (5000, 2500), (7500, 2500)]


def test_ac_2_2_floor_fails_without_returning_partial_result():
    client = FakeGsc(10_000, reject_above=0)
    with pytest.raises(GoogleAccountError, match="^response_too_large$"):
        run(client, row_limit=10_000)
    assert requests(client) == [(0, n) for n in (5000, 2500, 1250, 625, 500)]


def test_small_remaining_batch_never_upsized():
    client = FakeGsc(10_000, reject_above=0)
    with pytest.raises(GoogleAccountError, match="^response_too_large$"):
        run(client, row_limit=301)
    assert requests(client) == [(0, 301)]


def test_successful_small_remainder_and_shrink_of_nonstandard_size():
    client = FakeGsc(10_000, reject_above=500)
    assert indices(run(client, row_limit=1101)) == list(range(1101))
    assert requests(client) == [(0, 1101), (0, 550), (0, 500), (500, 500), (1000, 101)]


@pytest.mark.parametrize("code", ["site_denied", "deadline_exceeded", "agency_discovery_incomplete", "credentials_invalid"])
def test_only_size_errors_are_retried(code):
    client = FakeGsc(10_000, error=GoogleAccountError(code))
    with pytest.raises(GoogleAccountError, match=f"^{code}$"):
        run(client)
    assert requests(client) == [(0, 5000)]


def test_non_account_error_with_size_text_is_not_retried():
    client = FakeGsc(10_000, error=RuntimeError("response_too_large"))
    with pytest.raises(RuntimeError, match="^response_too_large$"):
        run(client)
    assert len(client.calls) == 1


def test_later_batch_error_never_returns_partial_rows():
    class LateFailure(FakeGsc):
        def query(self, *, siteUrl, body):
            if body["startRow"]:
                self.error = GoogleAccountError("deadline_exceeded")
            return super().query(siteUrl=siteUrl, body=body)
    client = LateFailure(10_000)
    with pytest.raises(GoogleAccountError, match="^deadline_exceeded$"):
        run(client)
    assert requests(client) == [(0, 5000), (5000, 5000)]


def use_legacy(monkeypatch, client):
    monkeypatch.setattr(tools, "is_hosted_production", lambda: False)
    monkeypatch.setattr(tools, "get_webmasters", lambda: client)


def test_ac_3_1_offset_and_short_meta(monkeypatch):
    client = FakeGsc(30_000)
    use_legacy(monkeypatch, client)
    result = tools.search_analytics(SITE, *DATES, start_row=25_000, row_limit=25_000)
    assert indices(result["data"]) == list(range(25_000, 30_000))
    assert requests(client) == [(25_000, 5000), (30_000, 5000)]
    meta = result["_meta"]
    assert {k: meta[k] for k in ("start_row", "row_limit", "rows_returned", "next_start_row")} == {
        "start_row": 25_000, "row_limit": 25_000, "rows_returned": 5000, "next_start_row": None,
    }
    assert meta["site_url"] == SITE
    assert meta["source"] == "webmasters.searchanalytics.query"
    assert meta["period"] == {"start": DATES[0], "end": DATES[1]}
    assert meta["filters"] == {"country": None, "device": None}


def test_ac_3_2_repeated_calls_until_null(monkeypatch):
    client = FakeGsc(60_000)
    use_legacy(monkeypatch, client)
    offset, all_rows, next_offsets, lengths = 0, [], [], []
    while offset is not None:
        result = tools.search_analytics(SITE, *DATES, start_row=offset, row_limit=25_000)
        all_rows.extend(result["data"])
        lengths.append(result["_meta"]["rows_returned"])
        offset = result["_meta"]["next_start_row"]
        next_offsets.append(offset)
    assert next_offsets == [25_000, 50_000, None]
    assert lengths == [25_000, 25_000, 10_000]
    assert indices(all_rows) == list(range(60_000))


BAD_ARGUMENTS = ([{"start_row": value} for value in (-1, 1.5, True, "10", None)]
                 + [{"row_limit": value} for value in (0, -5, 1.5, True, "10", None)])


@pytest.mark.parametrize("kwargs", BAD_ARGUMENTS)
def test_ac_3_3_strict_tool_arguments_before_routing(monkeypatch, kwargs):
    def forbidden(*args, **kwargs):
        pytest.fail("invalid paging arguments reached routing/credentials")
    monkeypatch.setattr(tools, "_read_client", forbidden)
    with pytest.raises(GoogleAccountError, match="^invalid_tool_arguments$"):
        tools.search_analytics(SITE, *DATES, **kwargs)


@pytest.mark.parametrize("kwargs", BAD_ARGUMENTS)
def test_helper_also_rejects_invalid_arguments_before_google(kwargs):
    client = FakeGsc(10_000)
    with pytest.raises(GoogleAccountError, match="^invalid_tool_arguments$"):
        run(client, **kwargs)
    assert not client.calls


def test_cap_and_default_metadata(monkeypatch):
    client = FakeGsc(30_000)
    use_legacy(monkeypatch, client)
    result = tools.search_analytics(SITE, *DATES, row_limit=99_999)
    assert result["_meta"]["row_limit"] == 25_000
    assert result["_meta"]["next_start_row"] == 25_000
    result = tools.search_analytics(SITE, *DATES)
    assert result["_meta"]["row_limit"] == 1000
    assert result["_meta"]["start_row"] == 0
    assert result["_meta"]["rows_returned"] == 1000
    assert result["_meta"]["next_start_row"] == 1000


def test_empty_offset_has_no_next_page(monkeypatch):
    client = FakeGsc(1000)
    use_legacy(monkeypatch, client)
    result = tools.search_analytics(SITE, *DATES, start_row=1000)
    assert result["data"] == []
    assert result["_meta"]["rows_returned"] == 0
    assert result["_meta"]["next_start_row"] is None


def test_query_fields_and_filters_unchanged_across_batches(monkeypatch):
    client = FakeGsc(10_000)
    use_legacy(monkeypatch, client)
    result = tools.search_analytics(SITE, *DATES, row_limit=6000, start_row=7,
                                  dimensions=["query", "page"], search_type="image",
                                  country="ESP", device="mobile")
    assert requests(client) == [(7, 5000), (5007, 1000)]
    for body in client.calls:
        assert body["startDate"] == DATES[0]
        assert body["endDate"] == DATES[1]
        assert body["dimensions"] == ["query", "page"]
        assert body["type"] == "image"
        assert body["dataState"] == "all"
        assert body["dimensionFilterGroups"] == [{"filters": [
            {"dimension": "country", "operator": "equals", "expression": "esp"},
            {"dimension": "device", "operator": "equals", "expression": "MOBILE"},
        ]}]
    assert result["_meta"]["filters"] == {"country": "ESP", "device": "mobile"}


@pytest.mark.parametrize("response", [None, [], "bad", {"rows": None}, {"rows": {}},
                                      {"rows": ()}, {"rows": [None]}, {"rows": ["bad"]},
                                      {"rows": [{"keys": [object()]}]},
                                      {"rows": [{"clicks": float("nan")}]},
                                      {"rows": [{1: "bad"}]}])
def test_legacy_malformed_pages_fail_closed(response):
    client = SimpleNamespace(searchanalytics=lambda: SimpleNamespace(
        query=lambda **kwargs: SimpleNamespace(execute=lambda: response)))
    with pytest.raises(GoogleAccountError):
        run(client)


def test_legacy_excess_rows_fail_instead_of_silently_truncating():
    client = SimpleNamespace(searchanalytics=lambda: SimpleNamespace(
        query=lambda **kwargs: SimpleNamespace(execute=lambda: {"rows": [{}] * 2})))
    with pytest.raises(GoogleAccountError):
        run(client, row_limit=1)


def test_missing_rows_is_valid_empty_response():
    client = SimpleNamespace(searchanalytics=lambda: SimpleNamespace(
        query=lambda **kwargs: SimpleNamespace(execute=lambda: {})))
    assert run(client) == []


@pytest.mark.parametrize("kwargs,expected", [({}, 25_000), ({"row_limit": 1000}, 1000),
                                            ({"row_limit": 99_999}, 25_000),
                                            ({"fetch_all": True, "row_limit": 1}, 250_000)])
def test_run_query_uses_only_gsc_paging_for_exact_helper(kwargs, expected):
    client = FakeGsc(1)
    calls = []
    class Executor:
        def execute_gsc_paging(self, operation, *, max_rows):
            calls.append(("paging", max_rows))
            return operation(SimpleNamespace(gsc=client))
        def execute(self, operation):
            calls.append(("ordinary", None))
            return operation(SimpleNamespace(gsc=client))
    bound = tools._BoundRead(Executor())
    assert len(tools._run_query(bound, query_search_analytics, SITE, *DATES, **kwargs)) == 1
    assert calls == [("paging", expected)]
    # Even a lookalike function name must not gain assembled-result admission.
    def other_query(sdk):
        assert sdk is client
        return {"ok": True}
    other_query.__name__ = "query_search_analytics"
    assert tools._run_query(bound, other_query) == {"ok": True}
    assert calls[-1] == ("ordinary", None)


def test_ac_6_1_exact_approved_description():
    # Server registration may have already appended the unchanged suffix.
    base_doc = (tools.search_analytics.__doc__ or "").rstrip().removesuffix(GUARDRAIL_SUFFIX.rstrip())
    assert inspect.cleandoc(base_doc) == inspect.cleandoc('''Search Analytics query. Rows are sorted by clicks, highest first.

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
    response_too_large: lower row_limit or narrow the dates.''')
    params = inspect.signature(tools.search_analytics).parameters
    assert params["start_row"].default == 0
    assert params["start_row"].annotation == "StrictInt"
