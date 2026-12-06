"""Fail-closed startup and credential boundaries, using invented documents only."""

import json
from pathlib import Path

import pytest

from google_seo_mcp.team_oauth import TeamOAuthProvider


@pytest.fixture
def documents(tmp_path):
    github, client = tmp_path / "github.json", tmp_path / "client.json"
    for path in (github, client):
        path.write_text(
            json.dumps({"client_id": "invented-id", "client_secret": "invented-secret"})
        )
        path.chmod(0o600)
    return github, client, tmp_path / "state"


@pytest.mark.parametrize(
    "raw",
    [
        '{"client_id":"invented-id","client_id":"invented-other","client_secret":"invented"}',
        '{"client_id":"invented-id","client_secret":"invented","extra":"invented"}',
        '{"client_id":"invented-id","client_secret":""}',
        '{"client_id":"invented-id","client_secret":"invented\\n"}',
        '{"client_id":"invented-id","client_secret":true}',
        "x" * 16385,
    ],
)
def test_bad_credential_documents_refuse_before_state(documents, raw):
    github, client, state = documents
    client.write_text(raw)
    with pytest.raises(ValueError):
        TeamOAuthProvider("https://seo.example.test", github, client, state)
    assert not state.exists()


def test_world_readable_secret_and_symlink_refused(documents):
    github, client, state = documents
    client.chmod(0o644)
    with pytest.raises(ValueError):
        TeamOAuthProvider("https://seo.example.test", github, client, state)
    client.chmod(0o600)
    alias = client.with_name("alias.json")
    alias.symlink_to(client)
    with pytest.raises(OSError):
        TeamOAuthProvider("https://seo.example.test", github, alias, state)
    assert not state.exists()


def test_state_must_be_private_and_not_secret_mount(documents):
    github, client, state = documents
    state.mkdir(mode=0o755)
    with pytest.raises(ValueError):
        TeamOAuthProvider("https://seo.example.test", github, client, state)
    assert state.stat().st_mode & 0o777 == 0o755  # no silent permission repair
    with pytest.raises(ValueError):
        TeamOAuthProvider("https://seo.example.test", github, client, Path("/run/secrets/state"))


def test_epoch_is_persistent_private_and_never_regenerated_when_invalid(documents):
    github, client, state = documents
    TeamOAuthProvider("https://seo.example.test", github, client, state)
    key = state / "epoch.key"
    original = key.read_bytes()
    assert len(original) == 32 and key.stat().st_mode & 0o777 == 0o600
    assert (state / "oauth.sqlite3").stat().st_mode & 0o777 == 0o600
    TeamOAuthProvider("https://seo.example.test", github, client, state)
    assert key.read_bytes() == original
    key.write_bytes(b"invented-invalid")
    with pytest.raises(ValueError):
        TeamOAuthProvider("https://seo.example.test", github, client, state)
    assert key.read_bytes() == b"invented-invalid"
