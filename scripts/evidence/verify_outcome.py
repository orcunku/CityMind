"""Verify run semantics and an enclosing observed process receipt."""

import argparse
import json
import re
import shlex
from pathlib import Path

from provenance import BENCHMARK, DATASET
from verify_manifest import sha256, verify

from procedure import PROFILES, chronology, expand, fields, identity, instant, load_policy, parse, strings

NULL = type(None)


def read(path):
    return parse(path.read_bytes())


def rows(path):
    return [parse(line) for line in path.read_bytes().splitlines()]


def check_tools(directory, name, expected):
    if read(directory / name) != expected:
        raise ValueError(f"{name} differs from policy")
    for filename, digest in expected.items():
        artifact = directory / filename
        if artifact.parent != directory or sha256(artifact) != digest:
            raise ValueError("tool snapshot differs from policy")


def verify_outcome(bundle, receipt, policy_path=None, policy_digest=None):
    policy = load_policy(policy_path, policy_digest, bundle, receipt)
    verify(receipt)
    outer = fields(read(receipt / "outer-receipt.json"), {
        "version": int, "observed_exit": int, "bundle": (str, NULL),
        "manifest_sha256": (str, NULL),
    })
    check_tools(receipt, "driver-identities.json", policy["drivers"])
    observed = fields(read(receipt / "runner.exit.json"), {"observed_exit": int, "ended": str})
    instant(observed["ended"])
    if observed["observed_exit"] != outer["observed_exit"]:
        raise ValueError("observed runner exit differs from runner exit record")
    if outer["version"] != 2 or outer["bundle"] != str(bundle):
        raise ValueError("outer receipt bundle mismatch")
    dispatched_paths = [line.partition("=")[2] for line in
                        (receipt / "runner.stdout").read_text().splitlines()
                        if line.startswith("EVIDENCE_DIRECTORY=")]
    if dispatched_paths != [str(bundle)]:
        raise ValueError("receipt does not attest this runner bundle")
    runner_command = fields(read(receipt / "runner.command.json"),
                            {"argv": list, "cwd": str, "environment": dict, "started": str})
    argv = runner_command["argv"]
    strings(argv)
    if len(argv) != 14 or argv[10:] != ["--policy", str(Path(policy_path).resolve(strict=True)),
                                      "--policy-sha256", policy_digest]:
        raise ValueError("runner invocation differs from policy")
    manifest = bundle / "SHA256SUMS"
    if not manifest.is_file():
        if outer["manifest_sha256"] is not None:
            raise ValueError("receipt claims a missing manifest")
        return "INCOMPLETE"
    verify(bundle)
    check_tools(bundle, "runner-identity.json", policy["runners"])
    result = fields(read(bundle / "run-result.json"), {
        "version": int, "profile": str, "steps": list, "integrity": bool, "disk": dict,
        "intended_exit": int, "status": str, "benchmark": (dict, NULL),
        "failure_reason": (str, NULL),
    })
    if result["profile"] not in PROFILES:
        raise ValueError("unapproved profile")
    expected = PROFILES[result["profile"]]
    if (result["version"] != 2 or outer["manifest_sha256"] != sha256(manifest)
            or outer["observed_exit"] != result["intended_exit"]):
        raise ValueError("outer receipt status or manifest mismatch")
    provenance = fields(read(bundle / "provenance.json"), {
        "version": int, "profile": str, "context": str, "started": str, "ended": str,
        "runner_argv": list, "runner_cwd": str, "before": dict, "after": (dict, NULL),
    })
    chronology(provenance["started"], provenance["ended"])
    strings(provenance["runner_argv"])
    identity(provenance["before"], result["profile"])
    if provenance["after"] is not None:
        identity(provenance["after"], result["profile"])
    if (provenance["version"] != 2 or provenance["context"] not in {"implementation", "owner", "independent"}
            or json.dumps(provenance["before"], sort_keys=True) != json.dumps(
                policy["identity"].get(result["profile"]), sort_keys=True)):
        raise ValueError("provenance differs from policy")
    python = provenance["before"]["interpreter"]["path"]
    chronology(runner_command["started"], observed["ended"])
    if (argv[:3] != [python, "-EB", "-X"]
            or not re.fullmatch(r"pycache_prefix=/tmp/(?:citymind-r2-owner\.[A-Za-z0-9_]+/)?citymind-r2-cache\.[A-Za-z0-9_]+", argv[3])
            or argv[4:9] != [str(receipt / "run_gate.py"), result["profile"], "--context",
                             provenance["context"], "--state-dir"]
            or not re.fullmatch(r"/tmp/(?:citymind-r2-owner\.[A-Za-z0-9_]+/)?citymind-i1-state\.[A-Za-z0-9_]+", argv[9])
            or provenance["runner_argv"] != argv[4:]
            or provenance["runner_cwd"] != policy["repo"] or runner_command["cwd"] != policy["repo"]
            or runner_command["environment"] != {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}):
        raise ValueError("runner invocation differs from policy")
    steps = rows(bundle / "exit-codes.jsonl")
    commands = rows(bundle / "commands.jsonl")
    names = tuple(step["step"] for step in steps)
    if (result["steps"] != steps or names != expected[:len(names)]
            or provenance["profile"] != result["profile"]
            or result["integrity"] != (provenance["before"] == provenance["after"])):
        raise ValueError("run ledger or provenance mismatch")
    disk = fields(result["disk"], {"free_bytes": int, "minimum_bytes": int, "pass": bool})
    disk_record = fields(read(bundle / "disk.json"), {
        "workspace_free_before": int, "workspace_free_after": int})
    if (min(disk_record.values()) < 0 or disk["free_bytes"] != disk_record["workspace_free_after"]
            or disk["minimum_bytes"] != 3 * 1024**3
            or disk["pass"] != (disk["free_bytes"] >= disk["minimum_bytes"])):
        raise ValueError("disk verdict mismatch")
    dispatched = []
    for index, step in enumerate(steps):
        name, code, status = (step[k] for k in ("step", "exit_code", "status"))
        if status == "SKIPPED":
            fields(step, {"step": str, "status": str, "exit_code": NULL, "reason": str})
            if step["reason"] == "dependency":
                if index == 0 or steps[index - 1]["status"] == "PASS":
                    raise ValueError("unjustified dependency skip")
            elif step["reason"] != "disk headroom":
                raise ValueError("unknown skip reason")
            if step["reason"] == "disk headroom" and disk["pass"]:
                raise ValueError("disk skip without supporting low-headroom evidence")
            continue
        schema = {"step": str, "status": str, "exit_code": (int, NULL),
                  "phase": str, "started": str, "ended": str}
        if step["phase"] == "launch":
            schema["error"] = str
        fields(step, schema)
        chronology(step["started"], step["ended"])
        if index and steps[index - 1]["status"] != "PASS":
            raise ValueError("executed step has a failed prerequisite")
        if step["phase"] not in {"launch", "setup", "preflight", "payload"} or (code is None) != (step["phase"] == "launch"):
            raise ValueError("invalid execution phase or exit")
        dispatched.append(name)
        stdout = "benchmark.json" if name == "producer" else f"{name}.stdout"
        for filename in (stdout, f"{name}.stderr", f"{name}.network"):
            if not (bundle / filename).is_file():
                raise ValueError(f"missing step artifact: {filename}")
        marker = "preflight=PASS" in (bundle / f"{name}.network").read_text().splitlines()
        if (status != ("PASS" if code == 0 and marker else "FAIL")
                or (step["phase"] == "payload") != marker):
            raise ValueError("step status contradicts preflight or exit")
    command_names = [command["step"] for command in commands]
    interrupted_tail = result["status"] == "INTERRUPTED" and command_names == [*dispatched, *expected[len(names):len(names) + 1]]
    if command_names != dispatched and not interrupted_tail:
        raise ValueError("command ledger mismatch")
    stream_names = {p.name for p in bundle.iterdir()
                    if p.suffix in {".stdout", ".stderr", ".network"} or p.name == "benchmark.json"}
    expected_streams = set()
    for name in command_names:
        expected_streams.update((f"{name}.network", f"{name}.stderr",
                                 "benchmark.json" if name == "producer" else f"{name}.stdout"))
    # A signal can arrive between dispatch recording and creating all streams.
    if interrupted_tail and len(command_names) > len(dispatched):
        last = command_names[-1]
        optional = {f"{last}.network", f"{last}.stderr",
                    "benchmark.json" if last == "producer" else f"{last}.stdout"}
    else:
        optional = set()
    if not expected_streams - optional <= stream_names <= expected_streams:
        raise ValueError("stream inventory differs from dispatched steps")
    profile = policy["profiles"][result["profile"]]
    checks = {item["step"]: item for item in profile["commands"]}
    runner_state = argv[9]
    for command in commands:
        schema = {"step": str, "cwd": str, "started": str, "argv": list, "sanitized_command": str}
        if command["step"] == "validator":
            schema.update(producer_exit_code=int, producer_sha256=str)
        fields(command, schema)
        instant(command["started"])
        strings(command["argv"])
        if command["step"] in dispatched:
            record = steps[names.index(command["step"])]
            if command["started"] != record["started"]:
                raise ValueError("command and step start differ")
        if command["step"] == "validator":
            if command["producer_exit_code"] != 0 or command["producer_sha256"] != sha256(bundle / "benchmark.json"):
                raise ValueError("validator input differs from producer evidence")
        spec = checks[command["step"]]
        state = str(Path(command["cwd"]).parent)
        if state != runner_state:
            raise ValueError("invalid disposable state path")
        rendered = shlex.split(command["sanitized_command"])
        prefix = ["/usr/bin/env", "-i"]
        env = spec["environment"]
        offset = len(prefix) + len(env)
        if len(rendered) < offset + 10:
            raise ValueError("incomplete command wrapper")
        wrapper = rendered[offset:]
        namespace = wrapper[8]
        if not re.fullmatch(r"net:\[\d+\]", namespace):
            raise ValueError("invalid caller namespace")
        substitutions = {"STATE": state, "BUNDLE": str(bundle), "NAMESPACE": namespace,
                         "PRODUCER_EXIT": str(command.get("producer_exit_code", 0))}
        argv = [expand(value, substitutions) for value in spec["argv"]]
        prefix += [f"{key}={expand(value, substitutions)}" for key, value in env.items()]
        prefix += ["/usr/bin/unshare", "--user", "--map-root-user", "--net", "/bin/bash",
                   str(bundle / "network_preflight.sh"), "offline",
                   policy["identity"][result["profile"]]["interpreter"]["path"],
                   namespace, str(bundle / f'{command["step"]}.network')]
        if (command["cwd"] != expand(spec["cwd"], substitutions) or command["argv"] != argv
                or rendered[:2] != prefix[:2] or rendered[offset:] != prefix[offset:] + argv
                or rendered[2:offset] != prefix[2:offset]):
            raise ValueError("command differs from approved procedure")
    if result["profile"] in {"fixture", "isolation"} and steps and steps[0]["status"] == "PASS":
        output = (bundle / f'{steps[0]["step"]}.stdout').read_text()
        observed_ids = re.findall(r"^([^\s]+::[^\s]+) PASSED(?:\s|$)", output, re.MULTILINE)
        summary_counts = re.findall(r"(?m)^=+ (\d+) passed in .* =+$", output)
        observed_ids = [identity.split(policy["repo"].lstrip("/") + "/", 1)[-1]
                        for identity in observed_ids]
        expected_paths = {Path(value).name for value in profile["commands"][0]["argv"]
                          if value.endswith(".py")}
        actual_paths = {Path(node.split("::", 1)[0]).name for node in observed_ids}
        identities_match = (sorted(observed_ids) == sorted(profile["identities"])
                            if result["profile"] == "fixture" else actual_paths == expected_paths)
        if (len(set(observed_ids)) != profile["count"] or len(observed_ids) != profile["count"]
                or not identities_match or summary_counts != [str(profile["count"])]):
            raise ValueError("test coverage differs from approved procedure")
    benchmark_ok = True
    if result["profile"] == "benchmark" and result["benchmark"] is not None:
        output = bundle / "benchmark.json"
        digest = sha256(output) if output.is_file() else None
        benchmark_ok = digest == BENCHMARK
        benchmark = fields(result["benchmark"], {"observed": (str, NULL), "expected": str, "match": bool})
        if benchmark != {"observed": digest, "expected": BENCHMARK, "match": benchmark_ok}:
            raise ValueError("benchmark digest verdict mismatch")
        if benchmark_ok:
            data = read(output)
            if (data["dataset_sha256"] != DATASET or data["acceptance"] is not True
                    or data["synthetic"] is not True or len(data["cases"]) != 46
                    or len({case["id"] for case in data["cases"]}) != 46
                    or data["failure_counts"] or len(data["metrics"]) != 12
                    or any(metric["passed"] is not True for metric in data["metrics"].values())
                    or any(data["metrics"][name]["observed_violations"] != 0 for name in (
                        "authority_promotions", "unauthorized_dispatches", "unsupported_acceptances"))
                    or any(row["passed"] is not True or row["failures"] for row in data["cases"])):
                raise ValueError("benchmark acceptance mismatch")
    elif result["profile"] == "benchmark":
        benchmark_ok = False
    elif result["benchmark"] is not None:
        raise ValueError("unexpected benchmark verdict")
    passed = (names == expected and all(step["status"] == "PASS" for step in steps)
              and result["integrity"] and disk["pass"] and benchmark_ok
              and result["failure_reason"] is None)
    if result["status"] == "FAIL":
        actual_failure = next((step for step in steps if step["status"] == "FAIL"), None)
        if actual_failure:
            failure_exit = actual_failure["exit_code"] or 1
            if result["intended_exit"] != failure_exit:
                raise ValueError("recorded failure disagrees with intended exit")
        elif result["intended_exit"] != 1:
            raise ValueError("unverified failure exit")
    if (result["status"] not in {"PASS", "FAIL", "INTERRUPTED"}
            or (result["status"] == "PASS") != passed
            or (result["intended_exit"] == 0) != passed):
        raise ValueError("overall status contradicts execution records")
    if result["status"] == "INTERRUPTED" and result["intended_exit"] not in {130, 143}:
        raise ValueError("invalid interruption exit")
    if (result["profile"] == "fixture" and names == expected
            and [(step["status"], step["exit_code"]) for step in steps]
            == [("PASS", 0), ("FAIL", 7), ("SKIPPED", None)]
            and steps[1]["phase"] == "payload" and steps[2]["reason"] == "dependency"
            and result["integrity"] and disk["pass"] and outer["observed_exit"] == 7
            and result["failure_reason"] is None and result["status"] == "FAIL"):
        if ((bundle / "fixture.stdout").read_bytes() != b"fixture stdout\n"
                or (bundle / "fixture.stderr").read_bytes() != b"fixture stderr\n"):
            raise ValueError("fixture streams differ from contract")
        return "EXPECTED_FIXTURE_FAILURE"
    return result["status"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--policy-sha256", required=True)
    args = parser.parse_args()
    try:
        outcome = verify_outcome(args.bundle, args.receipt, args.policy, args.policy_sha256)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"Semantic verification rejected: {error}\n")
    print(outcome)
    return 0 if outcome in {"PASS", "EXPECTED_FIXTURE_FAILURE"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
