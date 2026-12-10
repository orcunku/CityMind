#!/usr/bin/env python3
"""Enclose runner invocations and disposable network controls in private receipts."""

import argparse
from datetime import datetime, timezone
import json
import os
import shutil
from pathlib import Path
import sys
import tempfile

from provenance import EVIDENCE_ROOT, STARTUP_ENV, capture as provenance, verify_evidence_root
from procedure import load_policy
from supervision import adopted_children, capture
from verify_manifest import seal as seal_manifest, sha256
from verify_outcome import verify_outcome

ROOT = Path("/workspaces/CityMind")
TOOLS = Path(__file__).absolute().parent
PYTHON = ROOT / ".venv-multiprovider/bin/python"
DRIVERS = ("validate_r1.py", "run_gate.py", "network_preflight.sh", "network_controls.sh",
           "verify_manifest.py", "verify_outcome.py", "provenance.py", "procedure.py", "supervision.py")


def write(path, data):
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def save_json(path, value):
    write(path, (json.dumps(value, indent=2) + "\n").encode())


def snapshot(directory):
    identities = {}
    for name in DRIVERS:
        source = TOOLS / name
        write(directory / name, source.read_bytes())
        identities[name] = sha256(directory / name)
        if sha256(source) != identities[name]:
            raise ValueError(f"source changed during capture: {name}")
    save_json(directory / "driver-identities.json", identities)
    return identities


def invoke(directory, step, argv):
    now = lambda: datetime.now(timezone.utc).isoformat()
    save_json(directory / f"{step}.command.json",
              {"argv": argv, "cwd": str(ROOT), "environment": STARTUP_ENV, "started": now()})
    with (directory / f"{step}.stdout").open("xb") as stdout, (directory / f"{step}.stderr").open("xb") as stderr:
        status = capture(argv, cwd=ROOT, env=STARTUP_ENV, stdout=stdout, stderr=stderr, ceiling=285)
        save_json(directory / f"{step}.exit.json", {"observed_exit": status, "ended": now()})
        for stream in (stdout, stderr):
            os.fsync(stream.fileno())
    return status


def seal(directory, identities):
    for name, digest in identities.items():
        if sha256(directory / name) != digest or sha256(TOOLS / name) != digest:
            raise ValueError(f"driver changed: {name}")
    seal_manifest(directory)


def profile_capture(profile, context, receipt, identities, policy, policy_digest, state):
    argv = [str(PYTHON), "-EB", "-X", f"pycache_prefix={sys.pycache_prefix}",
            str(receipt / "run_gate.py"), profile, "--context", context, "--state-dir", str(state),
            "--policy", str(policy), "--policy-sha256", policy_digest]
    status = invoke(receipt, "runner", argv)
    lines = (receipt / "runner.stdout").read_text().splitlines()
    paths = [Path(line.split("=", 1)[1]) for line in lines if line.startswith("EVIDENCE_DIRECTORY=")]
    bundle = paths[0] if len(paths) == 1 and paths[0].parent == EVIDENCE_ROOT else None
    manifest = bundle / "SHA256SUMS" if bundle else None
    save_json(receipt / "outer-receipt.json", {
        "version": 2, "observed_exit": status, "bundle": str(bundle) if bundle else None,
        "manifest_sha256": sha256(manifest) if manifest and manifest.is_file() else None,
    })
    seal(receipt, identities)
    if bundle is None:
        print(f"{profile}: INCOMPLETE (runner exited {status} before creating a bundle)")
        return 1
    print(f"BUNDLE={bundle}")
    try:
        outcome = verify_outcome(bundle, receipt, policy, policy_digest)
    except (ValueError, KeyError, TypeError, OSError) as error:
        print(f"semantic verification rejected: {error}", file=sys.stderr)
        return 1
    print(f"{profile}: {outcome} (observed runner exit {status})")
    return int(outcome not in {"PASS", "EXPECTED_FIXTURE_FAILURE"})


def network_capture(receipt):
    expected = {"N1": 0, "N2": 1, "N3": 1, "N3b": 0, "N4": 1, "N5": 1, "N6": 127}
    reasons = {"N2": "namespace", "N3": "routes", "N4": "interfaces", "N5": "mode"}
    results = {}
    state = tempfile.mkdtemp(prefix="citymind-r1-net-", dir=Path(sys.pycache_prefix).parent)
    for name, code in expected.items():
        marker = Path(state) / name
        log = receipt / f"{name}.network"
        write(log, b"")
        argv = ["/usr/bin/unshare", "--user", "--map-root-user", "--net", "/bin/bash",
                str(receipt / "network_controls.sh"), name, str(receipt / "network_preflight.sh"),
                str(PYTHON), os.readlink("/proc/self/ns/net"), str(log), str(marker)]
        actual = invoke(receipt, name, argv)
        details = log.read_text()
        setup = f"SETUP_OK {name}\n" in (receipt / f"{name}.stdout").read_text()
        passed = setup and actual == code and marker.exists() == (code == 0)
        if name in reasons:
            passed &= f"preflight rejected: {reasons[name]} " in details
        else:
            passed &= "preflight=PASS" in details
        if name == "N1":
            passed &= all(f"loopback connect verified: {ip}" in details for ip in ("127.0.0.1", "::1"))
        results[name] = {"status": "PASS" if passed else ("ISOLATION_TRANSITION_FAILED" if actual == 98
                                                   else "FAIL" if setup else "SETUP_FAILED"),
                         "exit": actual, "marker": marker.exists()}
    if list(adopted_children()):
        raise RuntimeError("network descendants remain; retaining private state")
    shutil.rmtree(state)
    save_json(receipt / "network-results.json", results)
    print(json.dumps(results))
    return int(any(result["status"] != "PASS" for result in results.values()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("fixture", "isolation", "benchmark", "network"))
    parser.add_argument("--context", required=True, choices=("implementation", "owner", "independent"))
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--network-receipt", type=Path)
    parser.add_argument("--policy-sha256", required=True)
    args = parser.parse_args()
    if dict(os.environ) != STARTUP_ENV or not sys.flags.ignore_environment or not sys.dont_write_bytecode:
        parser.exit(1, "launch with env -i PATH=/usr/bin:/bin LC_ALL=C and Python -EB\n")
    if not sys.pycache_prefix or not Path(sys.pycache_prefix).is_dir():
        parser.exit(1, "runner startup requires a private cache prefix\n")
    os.umask(0o077)
    verify_evidence_root(EVIDENCE_ROOT)
    policy_path = args.policy.resolve(strict=True)
    policy = load_policy(policy_path, args.policy_sha256, EVIDENCE_ROOT / "incoming-bundle",
                         EVIDENCE_ROOT / "incoming-receipt")
    approved_drivers = {name: sha256(TOOLS / name) for name in DRIVERS}
    if approved_drivers != policy["drivers"]:
        parser.exit(1, "driver hashes differ from policy\n")
    if policy["repo"] != str(ROOT) or any(
        provenance(ROOT, profile) != expected for profile, expected in policy["identity"].items()
    ):
        parser.exit(1, "repository provenance differs from policy\n")
    if (args.profile == "network") != (args.network_receipt is not None):
        parser.exit(1, "network profile requires the enclosing receipt directory\n")
    receipt = (args.network_receipt if args.network_receipt else
               Path(tempfile.mkdtemp(prefix=f"p04b3-i1-r2-{args.context}-{args.profile}-receipt.",
                                    dir=EVIDENCE_ROOT)))
    if (receipt.parent != EVIDENCE_ROOT or receipt.resolve() != receipt
            or receipt.stat().st_uid != os.getuid() or receipt.stat().st_mode & 0o777 != 0o700
            or (receipt / "SHA256SUMS").exists()):
        parser.exit(1, "unsafe receipt directory\n")
    print(f"RECEIPT={receipt}", flush=True)
    identities = snapshot(receipt)
    if identities != approved_drivers:
        parser.exit(1, "driver snapshot differs from policy\n")
    if args.profile == "network":
        return network_capture(receipt)
    state = Path(tempfile.mkdtemp(prefix="citymind-i1-state.", dir=Path(sys.pycache_prefix).parent))
    status = profile_capture(args.profile, args.context, receipt, identities,
                             policy_path, args.policy_sha256, state)
    if list(adopted_children()):
        raise RuntimeError("runner descendants remain; retaining private state")
    shutil.rmtree(state)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
