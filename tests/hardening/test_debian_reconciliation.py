"""Synthetic reconciliation controls. No installed image is asserted."""

from pathlib import Path
import runpy

import pytest

MODULE = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/reconcile_debian_findings.py"))


@pytest.mark.parametrize("fault", [None, "still-reported", "wrong-config", "wrong-layer", "old", "missing-os"])
def test_match_against_installed_image(fault):
    old, fixed = "1:2.38.1-5+deb12u3", "1:2.38.1-5+deb12u4"
    rows = [["fixture", "bsdutils", old, fixed[2:], "LOW"]]
    inventory = {("bsdutils", "amd64"): ("install ok installed", old if fault == "old" else fixed)}
    result = {"Class": "os-pkgs", "Type": "debian"}
    if fault == "still-reported":
        result["Vulnerabilities"] = [{"VulnerabilityID": "fixture", "PkgName": "bsdutils"}]
    scan = {"SchemaVersion": 2, "ArtifactType": "container_image",
            "Metadata": {"ImageID": "other" if fault == "wrong-config" else "image",
                         "DiffIDs": [] if fault == "wrong-layer" else ["layer"], "OS": {"Family": "debian"}},
            "Results": [] if fault == "missing-os" else [result]}
    args = (rows, inventory, scan, "image", ["layer"])
    if fault in (None, "still-reported"):
        [row] = MODULE["reconcile"](*args)
        assert row["fixed"] == fixed[2:] and row["target"] == row["installed"] == fixed
        assert row["reported"] is (fault == "still-reported")
    else:
        with pytest.raises(ValueError):
            MODULE["reconcile"](*args)


def test_wrong_history_is_never_reconciled():
    with pytest.raises(ValueError, match="historical evidence"):
        MODULE["historical_rows"](b"[]")
