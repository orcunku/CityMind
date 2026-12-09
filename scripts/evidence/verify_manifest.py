#!/usr/bin/env python3
"""Verify a private, flat evidence bundle against its SHA256SUMS."""

import argparse
import hashlib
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
