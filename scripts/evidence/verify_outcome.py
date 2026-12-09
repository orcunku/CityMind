"""Verify run semantics and an enclosing observed process receipt."""

import argparse
import json
from pathlib import Path

from provenance import BENCHMARK, DATASET
from verify_manifest import sha256, verify

PROFILES = {
    "fixture": ("fixture-tests", "fixture", "dependent"),
    "isolation": ("isolation",),
    "benchmark": ("producer", "validator"),
}


def read(path):
    return json.loads(path.read_text())


def verify_outcome(bundle, receipt):
    verify(receipt)
    outer = read(receipt / "outer-receipt.json")
    if outer["version"] != 1 or outer["bundle"] != str(bundle):
        raise ValueError("outer receipt bundle mismatch")
    manifest = bundle / "SHA256SUMS"
    if not manifest.is_file():
        return "INCOMPLETE"
    verify(bundle)
    result = read(bundle / "run-result.json")
    expected = PROFILES[result["profile"]]
    if (result["version"] != 1 or outer["manifest_sha256"] != sha256(manifest)
            or outer["observed_exit"] != result["intended_exit"]):
        raise ValueError("outer receipt status or manifest mismatch")
    provenance = read(bundle / "provenance.json")
    steps = [json.loads(line) for line in (bundle / "exit-codes.jsonl").read_text().splitlines()]
    commands = [json.loads(line) for line in (bundle / "commands.jsonl").read_text().splitlines()]
    names = tuple(step["step"] for step in steps)
    if (result["steps"] != steps or names != expected[:len(names)]
            or provenance["profile"] != result["profile"]
            or result["integrity"] != (provenance["before"] == provenance["after"])):
        raise ValueError("run ledger or provenance mismatch")
    disk = result["disk"]
    if (disk["free_bytes"] != read(bundle / "disk.json")["workspace_free_after"]
            or disk["minimum_bytes"] != 3 * 1024**3
            or disk["pass"] != (disk["free_bytes"] >= disk["minimum_bytes"])):
        raise ValueError("disk verdict mismatch")
    dispatched = []
    for step in steps:
        name, code, status = (step[k] for k in ("step", "exit_code", "status"))
        if status == "SKIPPED" and code is None:
            continue
        dispatched.append(name)
        stdout = "benchmark.json" if name == "producer" else f"{name}.stdout"
        for filename in (stdout, f"{name}.stderr", f"{name}.network"):
            if not (bundle / filename).is_file():
                raise ValueError(f"missing step artifact: {filename}")
        marker = "preflight=PASS" in (bundle / f"{name}.network").read_text().splitlines()
        if (status != ("PASS" if code == 0 and marker else "FAIL")
                or (step["phase"] == "payload") != marker):
            raise ValueError("step status contradicts preflight or exit")
    if [command["step"] for command in commands][:len(dispatched)] != dispatched:
        raise ValueError("command ledger mismatch")
    benchmark_ok = True
    if result["profile"] == "benchmark" and result["benchmark"] is not None:
        output = bundle / "benchmark.json"
        digest = sha256(output) if output.is_file() else None
        benchmark_ok = digest == BENCHMARK
        if result["benchmark"] != {"observed": digest, "expected": BENCHMARK, "match": benchmark_ok}:
            raise ValueError("benchmark digest verdict mismatch")
        if benchmark_ok:
            data = read(output)
            if (data["dataset_sha256"] != DATASET or not data["acceptance"]
                    or len({case["id"] for case in data["cases"]}) != 46
                    or data["failure_counts"]
                    or any(not row["passed"] or row["failures"] for row in data["cases"])):
                raise ValueError("benchmark acceptance mismatch")
    elif result["profile"] == "benchmark":
        benchmark_ok = False
    passed = (names == expected and all(step["status"] == "PASS" for step in steps)
              and result["integrity"] and disk["pass"] and benchmark_ok
              and result["failure_reason"] is None)
    if (result["status"] not in {"PASS", "FAIL", "INTERRUPTED"}
            or (result["status"] == "PASS") != passed
            or (result["intended_exit"] == 0) != passed):
        raise ValueError("overall status contradicts execution records")
    if (result["profile"] == "fixture" and names == expected
            and [(step["status"], step["exit_code"]) for step in steps]
            == [("PASS", 0), ("FAIL", 7), ("SKIPPED", None)]
            and steps[1]["phase"] == "payload" and steps[2]["reason"] == "dependency"
            and result["integrity"] and disk["pass"] and outer["observed_exit"] == 7
            and result["failure_reason"] is None and result["status"] == "FAIL"):
        return "EXPECTED_FIXTURE_FAILURE"
    return result["status"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    try:
        outcome = verify_outcome(args.bundle, args.receipt)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Semantic verification rejected: {error}\n")
    print(outcome)
    return 0 if outcome in {"PASS", "EXPECTED_FIXTURE_FAILURE"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
