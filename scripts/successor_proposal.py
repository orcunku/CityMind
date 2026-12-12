"""Produce a detached P04 v2 review record. This module cannot authorize execution."""

import argparse
import hashlib
import json
from pathlib import Path
import re


BASELINE = Path("/workspaces/citymind-reports/evidence/p04b2-i4-recovery.IVQQjWUD/source-test.sha256")
I4 = "986ff4d11c0fb0595dab74267f373a99649f44c774769d587e529be44cdd8ab2"
FIXED = {
    "scripts/evidence/provenance.py": "6cb4177aba5c641bba7d47fa04fd3c1a735a4228e3ff16640a816ba88a32aad8",
    "tests/evidence/test_evidence.py": "d1df9e023d0db0efe5bea9e474ecd045b414b11cad1bff66a968626d2c5e0abc",
}
ORDINARY = "e819c3a9df89f407eaedf4a8326152443883d96a274393a6a20a4ed3734b9854"
MANAGED = "6fb3e9d6f792a9df5c1a045a535b2e236dfe471c24d2c37bdb16c641b9b054dc"


def manifest(raw):
    entries = {}
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_./-]+)", line)
        if not match:
            raise ValueError("invalid digest row")
        digest, name = match.groups()
        if name in entries or any(part in ("", ".", "..") for part in name.split("/")):
            raise ValueError("duplicate or unsafe source")
        entries[name] = digest
    return entries


def compare(original, candidate):
    if original.keys() - candidate.keys():
        raise ValueError("historical path removed")
    if any(candidate.get(name) != digest for name, digest in FIXED.items()):
        raise ValueError("historical gate or fixture changed")
    changes = {}
    for name, digest in sorted(candidate.items()):
        if not name.startswith(("tests/", "src/")) or original.get(name) == digest:
            continue
        if name.startswith("tests/") and name not in original and not (
            name.startswith("tests/hardening/") or name in FIXED
        ):
            raise ValueError("new ordinary or managed test path")
        changes[name] = {"i4": original.get(name), "candidate": digest}
    return changes


def proposal(checkpoint, bundle_sha256, seal_sha256):
    def digest(raw):
        return hashlib.sha256(raw).hexdigest()

    seal = (checkpoint / "SHA256SUMS").read_bytes()
    if digest(seal) != seal_sha256:
        raise ValueError("unapproved checkpoint seal")
    pins = manifest(seal)

    def checked(name):
        data = (checkpoint / name).read_bytes()
        if digest(data) != pins.get(name):
            raise ValueError("checkpoint file drift")
        return data

    if digest(checked("source.bundle")) != bundle_sha256:
        raise ValueError("bundle identity mismatch")
    baseline = BASELINE.read_bytes()
    if digest(baseline) != I4:
        raise ValueError("historical manifest mismatch")
    original = manifest(baseline)
    head, tree = checked("revision.txt").decode("ascii").splitlines()
    if len(original) != 415 or not all(re.fullmatch("[0-9a-f]{40}", value) for value in (head, tree)):
        raise ValueError("inventory or revision format")
    source = checked("source.sha256")
    modes = checked("source-modes.txt")
    candidate = manifest(source)
    mode_paths = []
    for line in modes.decode("ascii").splitlines():
        match = re.fullmatch(r"100(?:644|755) blob [0-9a-f]{40}\t(.+)", line)
        if not match:
            raise ValueError("invalid tracked mode")
        mode_paths.append(match[1])
    if mode_paths != list(candidate):
        raise ValueError("manifest membership or order mismatch")
    return {
        "schema": "citymind.p04.successor-review.v2", "status": "PROPOSAL_ONLY",
        "branch": "p04-resume-09-implementation", "head": head, "tree": tree,
        "seal_sha256": seal_sha256, "bundle_sha256": bundle_sha256, "source_sha256": digest(source),
        "modes_sha256": digest(modes), "tracked_count": len(candidate),
        "i4_sha256": I4, "ordinary": [5054, ORDINARY], "managed": [96, MANAGED],
        "seconds": {"qualification": 150, "full_r2": 1620},
        "source_test_delta": compare(original, candidate),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("bundle_sha256")
    parser.add_argument("seal_sha256")
    args = parser.parse_args()
    print(json.dumps(proposal(args.checkpoint, args.bundle_sha256, args.seal_sha256), sort_keys=True, indent=2))
