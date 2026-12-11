#!/usr/bin/env python3
"""Verify the offline signed Debian index chain for the P04 archive closure."""

import argparse
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from install_runtime_debian import POLICY, load_policy, require


MIB = 1024**2
SHA256 = re.compile(r"[0-9a-f]{64}")
FINGERPRINT = re.compile(r"[A-F0-9]{40}")
INDEX = re.compile(r"main/binary-(amd64|all)/Packages\.(xz|gz)")
POOL = re.compile(r"pool/updates/main/(?:[A-Za-z0-9+.~_-]+/)+[A-Za-z0-9+.~_-]+\.deb")
CODE_NAME = "bookworm-security"


def pinned_bytes(path, maximum, pin, size=None):
    require(SHA256.fullmatch(pin), "invalid SHA-256 pin")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and 0 < info.st_size <= maximum and (size is None or info.st_size == size),
                f"unexpected input type or size: {path.name}")
        data = stream.read(info.st_size + 1)
    require(len(data) == info.st_size and hashlib.sha256(data).hexdigest() == pin,
            f"input differs from its pin: {path.name}")
    return data


def records(stream, limit):
    """Parse bounded Debian control paragraphs from a binary stream."""
    current = {}
    field = None
    consumed = 0
    paragraph_size = 0
    while raw := stream.readline(64 * 1024 + 1):
        consumed += len(raw)
        paragraph_size += len(raw)
        require(len(raw) <= 64 * 1024 and consumed <= limit and paragraph_size <= MIB,
                "Debian control file exceeds parsing bound")
        line = raw.decode("utf-8").rstrip("\r\n")
        if not line:
            if current:
                yield current
            current, field, paragraph_size = {}, None, 0
        elif line.startswith((" ", "\t")):
            require(field is not None, "unexpected Debian control continuation")
            current[field].append(line.strip())
        else:
            field, separator, value = line.partition(":")
            require(separator and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", field)
                    and field not in current, "invalid or repeated Debian control field")
            current[field] = [value.strip()]
    if current:
        yield current


def scalar(record, key):
    fields = record.get(key, [])
    require(len(fields) == 1 and fields[0], f"missing or non-scalar Debian field: {key}")
    return fields[0]


def authorize_release(release, suite, reference):
    fields, = records(io.BytesIO(release), MIB)
    require(scalar(fields, "Origin") == "Debian" and scalar(fields, "Suite") == suite
            and scalar(fields, "Codename") == CODE_NAME
            and "amd64" in scalar(fields, "Architectures").split()
            and {"main", "updates/main"}.intersection(scalar(fields, "Components").split()),
            "Debian Release does not match the authorized suite/component/architecture")
    date = parsedate_to_datetime(scalar(fields, "Date"))
    expires = parsedate_to_datetime(scalar(fields, "Valid-Until"))
    require(date.tzinfo is not None and expires.tzinfo is not None and date <= reference < expires,
            "Debian Release is outside its signed validity interval")
    require(fields.get("SHA256", [])[:1] == [""], "malformed signed SHA256 section")
    indexes = {}
    for row in fields["SHA256"][1:]:
        pin, size, path = row.split()
        require(SHA256.fullmatch(pin) and size.isascii() and size.isdecimal() and path not in indexes,
                "invalid or duplicate SHA256 descriptor in Debian Release")
        indexes[path] = (pin, int(size))
    return date, expires, indexes


def signature(keyring, signed, fingerprint, reference):
    require(FINGERPRINT.fullmatch(fingerprint), "expected an exact signing-key fingerprint")
    with tempfile.TemporaryDirectory(prefix="citymind-debian-release-") as directory:
        scratch = Path(directory)
        key = scratch / "approved.gpg"
        message = scratch / "InRelease"
        body = scratch / "Release"
        key.write_bytes(keyring)
        message.write_bytes(signed)
        result = subprocess.run(
            ["/usr/bin/gpgv", "--homedir", str(scratch), "--keyring", str(key),
             "--status-fd", "1", "--output", str(body), str(message)],
            capture_output=True, check=False, timeout=15, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
        rows = [line.split() for line in result.stdout.decode("utf-8").splitlines()]
        require(all(len(row) >= 2 and row[0] == "[GNUPG:]" for row in rows), "malformed gpgv status")
        signatures = [row for row in rows if row[1] == "VALIDSIG"]
        matching = [row for row in signatures if row[2] == fingerprint]
        require(len(matching) == 1, "approved Debian signing key did not sign exactly once")
        signature_row = matching[0]
        require(len(signature_row) >= 11 and signature_row[9] in {"8", "9", "10"},
                "Debian signature requires SHA-256, SHA-384 or SHA-512")
        # Snapshot releases can have several signatures. An unrelated issuer
        # with no trusted key cannot disqualify an independently pinned valid
        # signature. Reject every other gpgv failure, including a bad signature.
        bad = {"BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NODATA", "FAILURE", "ERROR", "BADARMOR"}
        missing = {row[2] for row in rows if row[1] == "NO_PUBKEY"}
        errors = [row for row in rows if row[1] == "ERRSIG"]
        require(not any(row[1] in bad for row in rows)
                and (result.returncode == 0 and not errors and not missing
                     or result.returncode == 2 and bool(missing)
                     and {row[2] for row in errors} == missing
                     and all(len(row) >= 8 and row[7] == "9" for row in errors)
                     and fingerprint[-16:] not in missing),
                "Debian signature verification failed")
        signed_at = datetime.fromtimestamp(int(signature_row[4]), timezone.utc)
        require(signed_at <= reference, "Debian signature is newer than the approved reference")
        return body.read_bytes(), signed_at


def bind_packages(index, target_arch, manifest, targets, files):
    matches = {}
    filenames = {key: filename for filename, key in files.items()}
    for row in records(index, 128 * MIB):
        name, arch = scalar(row, "Package"), scalar(row, "Architecture")
        target = targets.get((name, arch))
        if target is None or scalar(row, "Version") != target[1]:
            continue
        require(arch in (target_arch, "all"), f"unexpected package architecture in signed index: {name}")
        staged = filenames[name, arch]
        pool = scalar(row, "Filename")
        remote_name = f"{name}_{target[1].split(':', 1)[-1]}_{arch}.deb"
        require(POOL.fullmatch(pool) and Path(pool).name == remote_name
                and not ({"..", "."} & set(Path(pool).parts)),
                f"unexpected pool path for pinned package: {name}")
        size = scalar(row, "Size")
        digest = scalar(row, "SHA256")
        require(size.isascii() and size.isdecimal() and 0 < int(size) <= 32 * MIB
                and digest == manifest[staged] and staged not in matches,
                f"invalid, mismatched or duplicate pinned package record: {name}")
        matches[staged] = {"package": name, "version": target[1], "architecture": arch,
                           "pool_path": pool, "size": int(size), "sha256": digest}
    return matches


def verify(args):
    manifest, targets, files = load_policy(args.policy)
    reference = (datetime.now(timezone.utc) if args.historical_at is None else
                 datetime.strptime(args.historical_at, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc))
    require(reference <= datetime.now(timezone.utc), "Debian validity reference is in the future")
    keyring = pinned_bytes(args.keyring, 4 * MIB, args.keyring_sha256)
    signed = pinned_bytes(args.inrelease, MIB, args.inrelease_sha256)
    release, signed_at = signature(keyring, signed, args.signer, reference)
    date, expires, descriptors = authorize_release(release, args.suite, reference)
    matches, indexes, architectures = {}, {}, set()
    for name, local_path in args.index:
        parsed = INDEX.fullmatch(name)
        require(parsed and name in descriptors and parsed[1] not in architectures,
                f"unexpected, unsigned or duplicate index: {name}")
        arch, compression = parsed.groups()
        architectures.add(arch)
        pin, size = descriptors[name]
        payload = pinned_bytes(Path(local_path), 32 * MIB, pin, size)
        opener = lzma.open if compression == "xz" else gzip.open
        with opener(io.BytesIO(payload), "rb") as stream:
            rows = bind_packages(stream, arch, manifest, targets, files)
        for staged, entry in rows.items():
            require(staged not in matches or matches[staged] == entry,
                    f"conflicting signed package records: {staged}")
            matches[staged] = entry
        indexes[name] = {"size": size, "sha256": pin}
    require("amd64" in architectures and matches.keys() == manifest.keys(),
            "signed indexes do not cover the exact Debian closure")
    return {
        "schema": 1, "suite": args.suite, "codename": CODE_NAME,
        "policy": POLICY, "inrelease_sha256": args.inrelease_sha256, "keyring_sha256": args.keyring_sha256,
        "signing_fingerprint": args.signer, "signature_time": signed_at.isoformat(),
        "release_date": date.isoformat(), "valid_until": expires.isoformat(),
        "validity_reference": reference.isoformat(), "historical_validity": args.historical_at is not None,
        "indexes": indexes, "archives": matches,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--inrelease", type=Path, required=True)
    parser.add_argument("--inrelease-sha256", required=True)
    parser.add_argument("--keyring", type=Path, required=True)
    parser.add_argument("--keyring-sha256", required=True)
    parser.add_argument("--signer", required=True)
    parser.add_argument("--suite", required=True)
    parser.add_argument("--index", nargs=2, action="append", required=True, metavar=("SIGNED_NAME", "FILE"))
    parser.add_argument("--historical-at", help="Owner-approved UTC reference for the pinned historical snapshot")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    result = verify(args)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
