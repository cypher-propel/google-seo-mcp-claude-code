#!/usr/bin/env python3
"""Install a NEW v1 Bing credential without reading/changing the primary key.

Host defaults use /home/propel/google-seo-secrets-oauth. For a secrets mount use
--primary /run/secrets/bing-webmaster.json --output /run/secrets/bing-webmaster-2.json.
Run as an operator able to preserve the primary file's uid, gid and mode.
Existing output files (including symlinks) are never overwritten.
"""

import argparse
import getpass
import json
import os
import secrets
import stat
import sys
import warnings
from pathlib import Path


DEFAULT_DIRECTORY = Path("/home/propel/google-seo-secrets-oauth")


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's normal errors can echo a mistakenly supplied key argument.
        self.exit(2, "Invalid arguments; use --help. Keys are accepted only at the hidden prompt.\n")


def _parent_fd(path: Path) -> int:
    """Pin the parent directory, rejecting symlinks in every component."""
    if not path.is_absolute() or ".." in path.parts or not path.name:
        raise ValueError("absolute filename required")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def install(primary: Path, output: Path, key: str) -> None:
    """Publish a complete file exclusively; caller must not log exceptions/keys."""
    normalized = key.strip()
    if not normalized:
        raise ValueError("empty key")
    # ensure_ascii also handles arbitrary pasted Unicode without key-bearing errors.
    payload = (json.dumps({"version": 1, "api_key": normalized}, ensure_ascii=True) + "\n").encode("ascii")
    primary_dir = output_dir = primary_fd = temp_fd = None
    temp_name = None
    try:
        primary_dir = _parent_fd(primary)
        primary_fd = os.open(primary.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                             | os.O_CLOEXEC, dir_fd=primary_dir)
        source = os.fstat(primary_fd)
        if not stat.S_ISREG(source.st_mode):
            raise ValueError("primary must be a regular file")
        output_dir = _parent_fd(output)
        # Fast refusal before writing; os.link below is the authoritative race-safe check.
        try:
            os.stat(output.name, dir_fd=output_dir, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError("output already exists")
        candidate = ".bing-install-" + secrets.token_hex(16)
        temp_fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                          | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=output_dir)
        temp_name = candidate
        current = os.fstat(temp_fd)
        if (current.st_uid, current.st_gid) != (source.st_uid, source.st_gid):
            os.fchown(temp_fd, source.st_uid, source.st_gid)
        # chown can clear mode bits, so restore mode afterwards.
        os.fchmod(temp_fd, stat.S_IMODE(source.st_mode))
        view = memoryview(payload)
        while view:
            written = os.write(temp_fd, view)
            if written <= 0:
                raise OSError("incomplete write")
            view = view[written:]
        os.fsync(temp_fd)
        os.close(temp_fd)
        temp_fd = None
        # Same-directory hard-link publication is atomic and cannot replace ANY entry.
        os.link(temp_name, output.name, src_dir_fd=output_dir,
                dst_dir_fd=output_dir, follow_symlinks=False)
        os.unlink(temp_name, dir_fd=output_dir)
        temp_name = None
        os.fsync(output_dir)
    finally:
        if temp_fd is not None:
            os.close(temp_fd)
        if temp_name is not None and output_dir is not None:
            try:
                os.unlink(temp_name, dir_fd=output_dir)
            except FileNotFoundError:
                pass
        for fd in (primary_fd, primary_dir, output_dir):
            if fd is not None:
                os.close(fd)


def main(argv=None) -> int:
    parser = SafeParser(description=__doc__)
    parser.add_argument("--primary", type=Path,
                        default=DEFAULT_DIRECTORY / "bing-webmaster.json")
    parser.add_argument("--output", type=Path,
                        default=DEFAULT_DIRECTORY / "bing-webmaster-2.json")
    args = parser.parse_args(argv)
    try:
        if not args.primary.is_absolute() or not args.output.is_absolute():
            raise ValueError("absolute filenames required")
        # Never permit getpass's non-terminal, echoing fallback.
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            key = getpass.getpass("Additional Bing API key (hidden): ")
        install(args.primary, args.output, key)
    except (Exception, KeyboardInterrupt):
        # No exception text, paths, input or tracebacks can expose pasted material.
        print("Installation failed; check paths, permissions and hidden terminal input.", file=sys.stderr)
        return 1
    print("Additional Bing credential installed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
