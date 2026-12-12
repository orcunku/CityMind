"""Offline acceptance checks. BuildKit and daemon responses are synthetic."""
from pathlib import Path
import runpy
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[2]
VERIFY = runpy.run_path(str(ROOT / "scripts/verify_runtime_build.py"))


@pytest.mark.parametrize("arguments", [
    ["input"] * 7,
    ["--acceptance", *(["input"] * 7)],
    ["--baseline", *(["input"] * 8)],
])
def test_build_mode_requires_unambiguous_arguments(arguments):
    result = subprocess.run(
        ["/bin/bash", str(ROOT / "scripts/build_verified_images.sh"), *arguments],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 2
    assert "Usage:" in result.stderr


@pytest.mark.parametrize("fault", [None, "identity", "ancestor", "no-added-layers"])
def test_acceptance_checks_image_ancestry_and_identity(fault):
    identity = "sha256:" + "a" * 64
    base = {"manifest": "manifest", "diff_ids": ["base-layer"]}
    image = {"Id": identity, "Os": "linux", "Architecture": "amd64",
             "Config": {"User": "10001:10001"},
             "RootFS": {"Type": "layers", "Layers": ["base-layer", "app-layer"]}}
    metadata = {"containerimage.config.digest": identity}
    if fault == "identity":
        metadata["containerimage.config.digest"] = "different"
    elif fault == "ancestor":
        image["RootFS"]["Layers"][0] = "different"
    elif fault == "no-added-layers":
        image["RootFS"]["Layers"].pop()
    if fault:
        with pytest.raises(ValueError):
            VERIFY["verify_image"](base, image, metadata, identity)
    else:
        assert VERIFY["verify_image"](base, image, metadata, identity)["image"] == identity


@pytest.mark.parametrize("fault", [None, "wrong-version", "wrong-arch", "extra-status", "policy"])
def test_acceptance_checks_live_all_status_inventory(fault):
    policy = ROOT / "requirements/locks/bookworm-runtime-amd64"
    inventory = []
    for line in (policy / "fixed-targets.tsv").read_text().splitlines():
        name, _, version = line.split("\t")
        inventory.append(["install ok installed", name, version,
                          "all" if name == "libpam-runtime" else "amd64"])
    receipt = {"policy": VERIFY["POLICY"].copy(), "inventory": inventory}
    live = [row.copy() for row in inventory]
    if fault == "wrong-version":
        live[0][2] = inventory[0][2].split(":")[-1]
    elif fault == "wrong-arch":
        live[0][3] = "arm64"
        receipt["inventory"] = live
    elif fault == "extra-status":
        live.append(["deinstall ok config-files", "extra", "1", "amd64"])
    elif fault == "policy":
        receipt["policy"].clear()
    actual = "\n".join("\t".join(row) for row in live)
    if fault:
        with pytest.raises(ValueError):
            VERIFY["verify_inventory"](policy, receipt, actual)
    else:
        VERIFY["verify_inventory"](policy, receipt, actual)


def test_database_update_window():
    from datetime import datetime

    verify = runpy.run_path(str(ROOT / "scripts/verify_trivy_freshness.py"))["verify"]
    metadata = {"Version": 2, "UpdatedAt": "2026-12-11T19:00:00Z", "NextUpdate": "2026-12-12T19:00:00Z"}
    start = datetime.fromisoformat(metadata["UpdatedAt"])
    verify(metadata, start)
    for now in (start.replace(day=10), datetime.fromisoformat(metadata["NextUpdate"])):
        with pytest.raises(ValueError):
            verify(metadata, now)
    with pytest.raises(ValueError):
        verify(dict(metadata, Version=1), start)
