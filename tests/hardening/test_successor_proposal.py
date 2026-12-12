"""A review record must never admit a changed historical control."""

from pathlib import Path
import runpy

import pytest

MODULE = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/successor_proposal.py"))
FIXED = MODULE["FIXED"]


@pytest.mark.parametrize("name", [*FIXED, "tests/unit/new.py", "tests/evidence/extra.py"])
def test_review_rejects_control_drift(name):
    with pytest.raises(ValueError):
        MODULE["compare"]({}, {**FIXED, name: "0" * 64})


def test_review_requires_complete_history_and_exposes_each_change():
    original = {"src/old.py": "a" * 64}
    with pytest.raises(ValueError, match="removed"):
        MODULE["compare"](original, FIXED)
    added = "tests/hardening/new.py"
    changes = MODULE["compare"](original, {**FIXED, "src/old.py": "b" * 64, added: "c" * 64})
    assert changes["src/old.py"] == {"i4": "a" * 64, "candidate": "b" * 64}
    assert changes[added]["i4"] is None


@pytest.mark.parametrize("name", ["../a", "/a", "a//b", "./a", "a\\b", ""])
def test_manifest_refuses_aliases(name):
    with pytest.raises(ValueError):
        MODULE["manifest"](f"{'f' * 64}  {name}\n".encode())


def test_seal_and_bundle_pins_are_independent(tmp_path):
    import hashlib

    digest = lambda b: hashlib.sha256(b).hexdigest()
    seal = f"{digest(b'bytes')}  source.bundle\n".encode()
    (tmp_path / "SHA256SUMS").write_bytes(seal)
    (tmp_path / "source.bundle").write_bytes(b"bytes")
    for bundle, pin, reason in [(digest(b"bytes"), "0" * 64, "seal"), ("0" * 64, digest(seal), "bundle")]:
        with pytest.raises(ValueError, match=reason):
            MODULE["proposal"](tmp_path, bundle, pin)
    (tmp_path / "source.bundle").write_bytes(b"drift")
    with pytest.raises(ValueError, match="drift"):
        MODULE["proposal"](tmp_path, digest(b"drift"), digest(seal))


def review_inputs(fault):
    import hashlib
    import json

    def digest(raw):
        return hashlib.sha256(raw).hexdigest()

    def encode(value):
        return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

    checkout = dict(head="a" * 40, tree="b" * 40, branch="p04-resume-09-implementation")
    files = dict(FIXED)
    if fault == "v1-bypass":
        files["scripts/evidence/provenance.py"] = "0" * 64
    source = "".join(f"{h}  {p}\n" for p, h in files.items()).encode()
    modes = "".join(f"100644 blob {'a' * 40}\t{p}\n" for p in files).encode()
    record = encode(dict(checkout, schema="citymind.p04.successor-review.v2",
                         status="ACTIVE" if fault == "activation" else "PROPOSAL_ONLY",
                         ordinary=[5054, MODULE["ORDINARY"]], managed=[96, MODULE["MANAGED"]],
                         i4_sha256=MODULE["I4"], seconds={"qualification": 150, "full_r2": 1620},
                         source_sha256=digest(source), modes_sha256=digest(modes), tracked_count=len(files)))
    identity = dict(head=checkout["head"], tree=checkout["tree"], manifest_sha256=digest(source),
                    tracked_count=len(files), path="/home/codespace/citymind-p04-successor")
    if fault == "old-revision":
        identity["head"] = "0" * 40
    execution = encode(dict(schema=2, roles={"successor": identity}, entries={"a": {}}, native={"b": {}}))
    review = dict(schema="citymind.p04.detached-review.v2", proposal_sha256=digest(record),
                  execution_sha256=digest(execution), issued=100, expires=110)
    if fault == "extra-grant":
        review["authorized"] = True
    detached = encode(review)
    if fault in checkout:
        checkout[fault] = "wrong"
    if fault == "modes":
        modes = modes.replace(b"100644", b"100755")
    if fault == "content":
        source = b"0" * 64 + source[64:]
    if fault == "missing":
        source = source.splitlines(keepends=True)[0]
    if fault == "unexpected":
        source += b"0" * 64 + b"  extra\n"
    return dict(record=record, detached=detached, detached_sha256="0" * 64 if fault == "pin" else digest(detached),
                checkout=checkout, source=source, modes=modes, execution=execution,
                fresh_execution=b"{}" if fault == "stale" else execution, now=110 if fault == "expiry" else 105)


def test_matching_review_never_authorizes_execution():
    outcome = MODULE["review_only"](**review_inputs(None))
    assert outcome["status"] == "REVIEW_ONLY" and outcome["authorized"] is False


@pytest.mark.parametrize("fault", [
    "head", "tree", "branch", "content", "modes", "missing", "unexpected", "stale",
    "old-revision", "expiry", "pin", "v1-bypass", "activation", "extra-grant",
])
def test_review_fails_closed(fault):
    with pytest.raises(ValueError):
        MODULE["review_only"](**review_inputs(fault))
