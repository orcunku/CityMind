"""Construct an implementation candidate policy from reviewed R1 templates."""

import argparse
import json
from pathlib import Path

from procedure import PROFILES
from provenance import capture
from run_gate import ROOT, TOOLS
from validate_r1 import DRIVERS
from verify_manifest import sha256


NEW_FIXTURES = ("test_external_policy", "test_duplicate_keys", "test_stale_bytecode",
                "test_positive_fixture_and_benchmark")


# Reviewed Option C fixture definitions in source order.
OPTION_C_FIXTURE_IDS = (
    "tests/evidence/test_evidence.py::test_runner_policy_arguments_bind_to_verifier",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[missing-policy]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[missing-digest]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[nonhex]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[short]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[uppercase]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[digest]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[inside]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[sibling]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[stale]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[dirty]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[profile-missing]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[profile-different]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[tool-bytes]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[tool-set]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[repo]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[cache]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[state]",
    "tests/evidence/test_evidence.py::test_direct_runner_rejects_before_allocation[ignored-candidate]",
    "tests/evidence/test_evidence.py::test_runner_capture_continuity[authorized]",
    "tests/evidence/test_evidence.py::test_runner_capture_continuity[between-checks]",
    "tests/evidence/test_evidence.py::test_runner_capture_continuity[post-run]",
    "tests/evidence/test_evidence.py::test_runner_capture_continuity[direct-mismatch]",
    "tests/evidence/test_evidence.py::test_profile_driver_checks_unselected_identity_before_allocation",
    "tests/evidence/test_evidence.py::test_profile_driver_passes_resolved_policy_to_runner",
    "tests/evidence/test_evidence.py::test_retained_disposition[valid]",
    "tests/evidence/test_evidence.py::test_retained_disposition[reappeared]",
    "tests/evidence/test_evidence.py::test_retained_disposition[denied]",
    "tests/evidence/test_evidence.py::test_retained_disposition[file]",
    "tests/evidence/test_evidence.py::test_retained_disposition[symlink]",
    "tests/evidence/test_evidence.py::test_retained_disposition[owner]",
    "tests/evidence/test_evidence.py::test_retained_disposition[mode]",
    "tests/evidence/test_evidence.py::test_retained_disposition[contents]",
    "tests/evidence/test_evidence.py::test_retained_disposition[access-acl]",
    "tests/evidence/test_evidence.py::test_retained_disposition[default-acl]",
    "tests/evidence/test_evidence.py::test_retained_disposition[approved-default-acl]",
    "tests/evidence/test_evidence.py::test_retained_disposition[present-missing]",
    "tests/evidence/test_evidence.py::test_three_absent_retained_roots[all-absent]",
    "tests/evidence/test_evidence.py::test_three_absent_retained_roots[third-directory]",
    "tests/evidence/test_evidence.py::test_three_absent_retained_roots[third-dangling-symlink]",
    "tests/evidence/test_evidence.py::test_three_absent_retained_roots[third-io-error]",
    "tests/evidence/test_evidence.py::test_clean_provenance_checkpoint_and_inventory",
    "tests/evidence/test_evidence.py::test_historical_and_candidate_manifests",
    "tests/evidence/test_evidence.py::test_starting_directory_inventory[valid]",
    "tests/evidence/test_evidence.py::test_starting_directory_inventory[missing-existing]",
    "tests/evidence/test_evidence.py::test_starting_directory_inventory[unexpected-existing]",
    "tests/evidence/test_evidence.py::test_starting_directory_inventory[missing-historical]",
    "tests/evidence/test_evidence.py::test_starting_directory_inventory[historical-existing-overlap]",
    "tests/evidence/test_evidence.py::test_starting_directory_inventory[historical-mount-overlap]",
    "tests/evidence/test_evidence.py::test_starting_directory_inventory[existing-mount-overlap]",
)

def build(reference):
    names = [*reference["fixture_ids"], *(
        f"tests/evidence/test_evidence.py::{name}" for name in NEW_FIXTURES
    )]
    names.extend(f"tests/evidence/test_evidence.py::test_procedure_regression[{case}]"
                 for case in ("SC8", "SC12", "SC13", "SC14", "SC17"))
    names.extend(
        f"tests/evidence/test_evidence.py::test_strict_procedure[{case}]"
        for case in ("receipt-swap", "policy-substitution", "wrong-profile", "wrong-order",
                     "wrong-env", "wrong-cwd", "duplicate-coverage", "missing-coverage",
                     "extra-coverage", "missing-stream", "bool-exit", "wrong-driver",
                     "nested-field", "invalid-time")
    )
    names.extend(OPTION_C_FIXTURE_IDS)
    if len(names) != len(set(names)):
        raise ValueError("duplicate expected fixture identity")
    environment = {key: value.replace("{state}", "{STATE}") for key, value in reference["payload_env"]}
    templates = {key: list(value) for key, value in reference["templates"].items()}
    templates["isolation"][templates["isolation"].index("-q")] = "-v"
    templates["validator"][-3] = "{BUNDLE}/benchmark.json"
    templates["validator"][-1] = "{PRODUCER_EXIT}"
    python = [reference["python"], "-B", "-X", "pycache_prefix={STATE}/cache", "-W", "error"]
    directory = Path(__file__).parent
    return {
        "version": 2, "authority": "implementation-candidate", "repo": str(ROOT),
        "identity": {profile: capture(ROOT, profile) for profile in PROFILES},
        "runners": {name: sha256(directory / name) for name in TOOLS},
        "drivers": {name: sha256(directory / name) for name in DRIVERS},
        "profiles": {
            profile: {
                "count": {"fixture": len(names), "isolation": 265, "benchmark": 0}[profile],
                "identities": names if profile == "fixture" else [],
                "commands": [
                    {"step": step, "argv": python + templates[step],
                     "environment": environment, "cwd": "{STATE}/work"}
                    for step in steps
                ],
            }
            for profile, steps in PROFILES.items()
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    digest = "1dd0cc6d84274897fe421fbcfdea46f3bb4a0d722d18fea1deda4fd4d833dfeb"
    if sha256(args.reference) != digest:
        parser.exit(1, "reviewed procedure reference digest mismatch\n")
    from run_gate import save
    save(args.output, json.dumps(build(json.loads(args.reference.read_text())), indent=2) + "\n")


if __name__ == "__main__":
    main()
