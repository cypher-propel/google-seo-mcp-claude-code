"""PI: real OAuth admission and hosted GSC paging with offline provider adapters."""
import json
from types import SimpleNamespace

from starlette.testclient import TestClient

from google_seo_mcp import auth, consumer_auth, server
from google_seo_mcp.google_accounts import clients
from tests.test_google_accounts_auth import custody, wire
from tests.test_gsc_large_hosted import ARGS, hosted
from tests.test_team_access import BASE, composition, rpc, sign_in


def test_oauth_user_paging_is_counted_and_audited(composition, hosted, monkeypatch):
    _, state, transport, registry, router, _, _ = hosted
    app, github_calls, _, _ = composition
    namespace = SimpleNamespace(router=router, clients=registry)
    monkeypatch.setattr(auth, "get_google_account_registry", lambda: namespace)
    # Use the actual safe audit emitter and private sink, not the P2 fixture collector.
    monkeypatch.setattr(server, "emit_hosted_audit", consumer_auth.emit_hosted_audit)
    state.compact = True
    assert clients.google_request_count is consumer_auth.google_request_count
    assert server.google_request_count is consumer_auth.google_request_count
    with TestClient(app, base_url=BASE, follow_redirects=False) as client:
        token = sign_in(client)
        assert len(github_calls) == 2
        for start in (0, 10000):
            transport.calls.clear()
            state.batches.clear()
            response = rpc(client, token, "tools/call", {
                "name": "gsc_search_analytics",
                "arguments": {**ARGS, "row_limit": 10000, "start_row": start},
            })
            assert response.status_code == 200
            result = response.json()["result"]
            assert not result.get("isError")
            data = json.loads(result["content"][0]["text"])
            assert len(data["data"]) == 10000
            assert data["_meta"]["next_start_row"] == start + 10000
            assert state.batches == [(start, 5000), (start + 5000, 5000)]
            rows = [json.loads(line) for line in app._test_audit_stream.getvalue().splitlines()]
            audit = [r for r in rows if r["tool"] == "gsc_search_analytics"][-1]
            assert audit["consumer"] == "github:invented-person"
            assert audit["outcome"] == "success" and audit["code"] is None
            # Includes real guarded discovery/refresh sends, not just paging sends.
            assert audit["google_requests"] == len(transport.calls)
            assert audit["google_requests"] >= 2
            assert set(audit) == {
                "request_id", "consumer", "tool", "outcome", "code",
                "google_requests", "duration_ms",
            }
        assert len([r for r in rows if r["tool"] == "gsc_search_analytics"]) == 2
    assert consumer_auth.google_request_count.get() is None
    assert clients.gsc_paging_used.get() is None
