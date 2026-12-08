"""Operator helper tests: temporary files and fake input only; never real secrets."""

import getpass
import importlib.util
import json
import os
import stat
import subprocess
import sys
import warnings
from pathlib import Path

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "install_bing_additional_key.py"
SPEC = importlib.util.spec_from_file_location("bing_install_helper", SCRIPT)
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)
FAKE = "fake-operator-key-not-a-real-secret"


@pytest.fixture
def files(tmp_path):
    primary = tmp_path / "primary.json"
    primary.write_text('{"version": 1, "api_key": "fake-original"}\n')
    primary.chmod(0o640)
    return primary, tmp_path / "additional.json"


def run_hidden(monkeypatch, files, key=FAKE):
    prompts = []

    def prompt(text):
        prompts.append(text)
        return key

    monkeypatch.setattr(helper.getpass, "getpass", prompt)
    result = helper.main(["--primary", str(files[0]), "--output", str(files[1])])
    assert prompts == ["Additional Bing API key (hidden): "]
    return result


@pytest.mark.parametrize("key", [FAKE, " \t\r\n" + FAKE + "\r\n \t", "\u2003" + FAKE + "\u2003",
                                  "fake key with spaces", "fake\ninternal\tcontrols", "x",
                                  "fake-\ud800", "fake-" + "x" * 17000])
def test_normalization_and_only_empty_refused(monkeypatch, files, key, capsys):
    before = files[0].read_bytes(), files[0].stat()
    assert run_hidden(monkeypatch, files, key) == 0
    assert json.loads(files[1].read_text()) == {"version": 1, "api_key": key.strip()}
    assert files[0].read_bytes() == before[0]
    assert files[0].stat().st_ino == before[1].st_ino
    output = capsys.readouterr()
    assert key.strip() not in output.out + output.err


@pytest.mark.parametrize("key", ["", " \n\t\r", "\u2003\n"])
def test_empty_does_not_create_file(monkeypatch, files, key, capsys):
    assert run_hidden(monkeypatch, files, key) == 1
    assert not files[1].exists()
    assert "failed" in capsys.readouterr().err


@pytest.mark.parametrize("mode", [0o600, 0o640, 0o400])
def test_mode_owner_and_primary_unchanged(monkeypatch, files, mode):
    files[0].chmod(mode)
    before = files[0].stat()
    assert run_hidden(monkeypatch, files) == 0
    after = files[1].stat()
    assert stat.S_IMODE(after.st_mode) == mode
    assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)
    assert files[0].stat() == before


def test_different_owner_preserved_when_privileged(monkeypatch, files):
    if os.geteuid() != 0:
        pytest.skip("different uid/gid requires root")
    os.chown(files[0], 12345, 12346)
    assert run_hidden(monkeypatch, files) == 0
    result = files[1].stat()
    assert (result.st_uid, result.st_gid) == (12345, 12346)
    assert stat.S_IMODE(result.st_mode) == 0o640


def test_atomic_publication_complete_and_fsynced(monkeypatch, files):
    original_link, original_fsync = helper.os.link, helper.os.fsync
    syncs = []

    def sync(fd):
        syncs.append(stat.S_ISDIR(os.fstat(fd).st_mode))
        return original_fsync(fd)

    def publish(src, dst, **kwargs):
        assert not files[1].exists()
        staged = files[1].parent / src
        assert json.loads(staged.read_text()) == {"version": 1, "api_key": FAKE}
        assert stat.S_IMODE(staged.stat().st_mode) == 0o640
        assert syncs == [False]
        return original_link(src, dst, **kwargs)

    monkeypatch.setattr(helper.os, "fsync", sync)
    monkeypatch.setattr(helper.os, "link", publish)
    assert run_hidden(monkeypatch, files) == 0
    assert syncs == [False, True]
    assert not list(files[1].parent.glob(".bing-install-*"))


@pytest.mark.parametrize("kind", ["primary", "hardlink", "symlink", "dangling", "regular", "directory"])
def test_existing_output_never_replaced(monkeypatch, files, kind):
    primary, output = files
    before = primary.read_bytes()
    if kind == "primary":
        output = primary
    elif kind == "hardlink":
        os.link(primary, output)
    elif kind == "symlink":
        output.symlink_to(primary)
    elif kind == "dangling":
        output.symlink_to(output.parent / "absent")
    elif kind == "directory":
        output.mkdir()
    else:
        output.write_text("keep-existing")
    old = output.lstat()
    assert run_hidden(monkeypatch, (primary, output)) == 1
    assert output.lstat() == old
    assert primary.read_bytes() == before
    assert not list(output.parent.glob(".bing-install-*"))


@pytest.mark.parametrize("kind", ["primary_symlink", "parent_symlink", "fifo", "directory"])
def test_unsafe_primary_or_parent(monkeypatch, files, kind):
    primary, output = files
    if kind == "primary_symlink":
        alias = primary.parent / "alias"
        alias.symlink_to(primary)
        primary = alias
    elif kind == "parent_symlink":
        alias = primary.parent / "alias"
        alias.symlink_to(primary.parent, target_is_directory=True)
        output = alias / output.name
    else:
        primary.unlink()
        if kind == "fifo":
            os.mkfifo(primary)
        else:
            primary.mkdir()
    assert run_hidden(monkeypatch, (primary, output)) == 1
    assert not output.exists()


@pytest.mark.parametrize("operation", ["write", "fchown", "fchmod", "fsync", "link"])
def test_failure_cleanup_and_no_exception_or_key_output(monkeypatch, files, operation, capsys):
    def fail(*args, **kwargs):
        raise OSError("must never print: " + FAKE)

    if operation == "fchown":
        # Force the differing-owner branch without requiring privilege.
        real_fstat = helper.os.fstat
        count = 0

        def metadata(fd):
            nonlocal count
            result = real_fstat(fd)
            count += 1
            if count == 2:
                values = list(result)
                values[4] = result.st_uid + 1
                return os.stat_result(values)
            return result

        monkeypatch.setattr(helper.os, "fstat", metadata)
    monkeypatch.setattr(helper.os, operation, fail)
    assert run_hidden(monkeypatch, files) == 1
    assert not files[1].exists()
    assert not list(files[1].parent.glob(".bing-install-*"))
    captured = capsys.readouterr()
    assert FAKE not in captured.out + captured.err
    assert "OSError" not in captured.out + captured.err


def test_publication_race_does_not_overwrite(monkeypatch, files):
    original = helper.os.link

    def race(src, dst, **kwargs):
        files[1].write_text("racing-writer")
        return original(src, dst, **kwargs)

    monkeypatch.setattr(helper.os, "link", race)
    assert run_hidden(monkeypatch, files) == 1
    assert files[1].read_text() == "racing-writer"
    assert not list(files[1].parent.glob(".bing-install-*"))


def test_temp_name_collision_not_deleted(monkeypatch, files):
    monkeypatch.setattr(helper.secrets, "token_hex", lambda n: "collision")
    existing = files[1].parent / ".bing-install-collision"
    existing.write_text("keep")
    assert run_hidden(monkeypatch, files) == 1
    assert existing.read_text() == "keep"


def test_hidden_prompt_fallback_refused(monkeypatch, files, capsys):
    def fallback(prompt):
        warnings.warn("fake warning " + FAKE, getpass.GetPassWarning)
        pytest.fail("must not continue to echo fallback")

    monkeypatch.setattr(helper.getpass, "getpass", fallback)
    assert helper.main(["--primary", str(files[0]), "--output", str(files[1])]) == 1
    captured = capsys.readouterr()
    assert FAKE not in captured.out + captured.err
    assert not files[1].exists()


@pytest.mark.parametrize("args", [["--key", FAKE], [FAKE], ["--primary"], ["--api-key=" + FAKE]])
def test_cli_bad_arguments_do_not_echo_keys(args):
    result = subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)
    assert result.returncode == 2
    assert FAKE not in result.stdout + result.stderr


def test_nonterminal_cli_never_reads_echoing_stdin(files):
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--primary", str(files[0]),
         "--output", str(files[1])],
        input=FAKE + "\n", capture_output=True, text=True, start_new_session=True,
        timeout=10,
    )
    assert result.returncode == 1
    assert FAKE not in result.stdout + result.stderr
    assert not files[1].exists()


def test_relative_paths_rejected_without_prompt(monkeypatch, files):
    monkeypatch.setattr(helper.getpass, "getpass", lambda prompt: pytest.fail("unexpected prompt"))
    assert helper.main(["--primary", "relative.json", "--output", str(files[1])]) == 1


def test_no_environment_key_source(monkeypatch, files):
    monkeypatch.setenv("BING_WEBMASTER_API_KEY_2", "fake-env-must-not-be-used")
    assert run_hidden(monkeypatch, files) == 0
    assert json.loads(files[1].read_text())["api_key"] == FAKE


def test_short_writes_are_completed(monkeypatch, files):
    original = helper.os.write
    monkeypatch.setattr(helper.os, "write", lambda fd, data: original(fd, data[:3]))
    assert run_hidden(monkeypatch, files) == 0
    assert json.loads(files[1].read_text())["api_key"] == FAKE


def test_host_defaults_and_help(capsys):
    assert helper.DEFAULT_DIRECTORY == Path("/home/propel/google-seo-secrets-oauth")
    with pytest.raises(SystemExit) as exc:
        helper.main(["--help"])
    assert exc.value.code == 0
    text = capsys.readouterr().out
    assert "--primary" in text and "--output" in text and "/run/secrets/" in text
