#!/usr/bin/env python3
"""Verify a private, flat evidence bundle against its SHA256SUMS."""

import argparse
import hashlib
import os
import re
import stat
from pathlib import Path


ENTRY = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)")
MANIFEST = "SHA256SUMS"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(directory):
    if directory.resolve(strict=True) != directory.absolute():
        raise ValueError("evidence path must not contain symbolic links")
    root = directory.lstat()
    if not stat.S_ISDIR(root.st_mode) or stat.S_IMODE(root.st_mode) != 0o700:
        raise ValueError("evidence directory must have mode 700")

    files = {}
    for path in directory.iterdir():
        metadata = path.lstat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or stat.S_IMODE(metadata.st_mode) != 0o600
            or metadata.st_nlink != 1
        ):
            raise ValueError(f"expected a private, unlinked regular file: {path.name}")
        files[path.name] = path

    manifest = files.pop(MANIFEST, None)
    if manifest is None:
        raise ValueError("missing SHA256SUMS")
    entries = {}
    for line in manifest.read_text(encoding="ascii").splitlines():
        match = ENTRY.fullmatch(line)
        if match is None:
            raise ValueError("malformed manifest entry")
        expected, name = match.groups()
        if name in entries:
            raise ValueError(f"duplicate manifest entry: {name}")
        entries[name] = expected

    if not entries or entries.keys() != files.keys():
        raise ValueError("manifest and evidence inventory differ")
    for name, expected in entries.items():
        if sha256(files[name]) != expected:
            raise ValueError(f"checksum mismatch: {name}")
    return len(entries)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def seal(directory):
    """Synchronize finished artifacts, then publish the terminal manifest once."""
    manifest = directory / MANIFEST
    if manifest.exists() or manifest.is_symlink():
        raise ValueError("refusing to rewrite a manifest")
    entries = []
    for path in sorted(directory.iterdir()):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError(f"unsafe artifact: {path.name}")
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        entry = f"{digest}  {path.name}"
        if ENTRY.fullmatch(entry) is None:
            raise ValueError(f"invalid artifact name: {path.name}")
        entries.append(entry)
    if not entries:
        raise ValueError("cannot seal an empty bundle")
    sync_directory(directory.parent)
    sync_directory(directory)
    with manifest.open("x", encoding="ascii") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write("\n".join(entries) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(directory)
    verify(directory)
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        count = verify(args.directory)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Evidence verification failed: {error}\n")
    print(f"Verified {count} evidence artifacts.")


if __name__ == "__main__":
    main()
