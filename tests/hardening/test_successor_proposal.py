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
