"""Fixtures for the I1 evidence tools, independent of application tests."""

import json
import errno
import py_compile
import shlex
import os
import tempfile
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest


TOOLS = Path(__file__).resolve().parents[2] / "scripts/evidence"
sys.path.insert(0, str(TOOLS))
from provenance import verify_evidence_root
from run_gate import verify_tools
from verify_outcome import verify_outcome
from verify_manifest import sha256, verify


@pytest.fixture
def bundle(tmp_path):
    tmp_path.chmod(0o700)
    artifact = tmp_path / "output.stdout"
    artifact.write_text("fixture\n")
    artifact.chmod(0o600)
    manifest = tmp_path / "SHA256SUMS"
    manifest.write_text(f"{sha256(artifact)}  {artifact.name}\n")
    manifest.chmod(0o600)
    return tmp_path


def test_manifest_verifies_exact_bundle(bundle):
    assert verify(bundle) == 1


@pytest.mark.parametrize("change", ["tamper", "extra", "mode", "symlink", "duplicate", "traversal",
                                     "missing", "hardlink", "empty", "directory-mode"])
def test_manifest_rejects_invalid_bundle(bundle, change):
    artifact = bundle / "output.stdout"
    manifest = bundle / "SHA256SUMS"
    if change == "tamper":
        artifact.write_text("modified")
    elif change == "extra":
        (bundle / "unexpected").write_text("extra")
    elif change == "mode":
        artifact.chmod(0o644)
    elif change == "symlink":
        (bundle / "unexpected").symlink_to(artifact)
    elif change == "duplicate":
        manifest.write_text(manifest.read_text() * 2)
    elif change == "missing":
        artifact.unlink()
    elif change == "hardlink":
        os.link(artifact, bundle / "hardlink")
    elif change == "empty":
        manifest.write_text("")
    elif change == "directory-mode":
        bundle.chmod(0o755)
    else:
        manifest.write_text(f"{sha256(artifact)}  ../output.stdout\n")
    with pytest.raises(ValueError):
        verify(bundle)


def test_changed_helper_fails_pre_execution_check(bundle):
    helper = bundle / "output.stdout"
    identities = {helper.name: sha256(helper)}
    verify_tools(bundle, identities)
    helper.write_text("changed after capture")
    with pytest.raises(ValueError, match="changed after capture"):
        verify_tools(bundle, identities)


def test_network_helper_rejects_current_namespace(tmp_path):
    payload = tmp_path / "payload-ran"
    result = subprocess.run([
        "/bin/bash", str(TOOLS / "network_preflight.sh"), "offline",
        sys.executable, os.readlink("/proc/self/ns/net"), str(tmp_path / "network"),
        "/usr/bin/touch", str(payload),
    ], check=False)
    assert result.returncode != 0
    assert "preflight rejected: namespace" in (tmp_path / "network").read_text()
    assert not payload.exists()


def test_symlinked_bundle_root(bundle):
    alias = bundle / "alias"
    alias.symlink_to(bundle, target_is_directory=True)
    with pytest.raises(ValueError, match="symbolic links"):
        verify(alias)


def test_directory_collision(tmp_path, monkeypatch):
    (tmp_path / "capture.occupied").mkdir()
    names = iter(("occupied", "available"))
    monkeypatch.setattr(tempfile, "_get_candidate_names", lambda: names)
    created = Path(tempfile.mkdtemp(prefix="capture.", dir=tmp_path))
    assert created.name == "capture.available"
    assert (tmp_path / "capture.occupied").is_dir()


@pytest.mark.parametrize("kind", ["permissions", "acl"])
def test_unsafe_evidence_root(tmp_path, kind):
    tmp_path.chmod(0o700)
    root = tmp_path / "evidence"
    root.mkdir(mode=0o700)
    for attribute in ("system.posix_acl_default", "system.posix_acl_access"):
        if attribute in os.listxattr(root):
            os.removexattr(root, attribute)
    verify_evidence_root(root)
    if kind == "permissions":
        root.chmod(0o777)
    else:
        os.setxattr(root, "system.posix_acl_default",
                    bytes.fromhex("0200000001000700ffffffff04000700ffffffff20000700ffffffff"))
    with pytest.raises(ValueError, match="unsafe evidence"):
        verify_evidence_root(root)


def put(directory, name, value):
    path = directory / name
    path.write_text(value if isinstance(value, str) else json.dumps(value))
    path.chmod(0o600)


def reseal(directory):
    put(directory, "SHA256SUMS", "".join(f"{sha256(p)}  {p.name}\n"
        for p in sorted(directory.iterdir()) if p.name != "SHA256SUMS"))


WHEN = "2026-12-09T20:00:00+00:00"


def synthetic_isolation(tmp_path):
    bundle = tmp_path / "bundle"
    receipt = tmp_path / "receipt"
    bundle.mkdir(mode=0o700)
    receipt.mkdir(mode=0o700)
    python = "/approved/python"
    state = "/tmp/citymind-i1-state.synthetic"
    modules = [f"tests/unit/test_synthetic_{i}.py" for i in range(9)]
    argv = [python, "-m", "pytest", *modules]
    env = {"HOME": f"{state}/home"}
    spec = {"step": "isolation", "argv": argv, "environment": {"HOME": "{STATE}/home"},
            "cwd": "{STATE}/work"}
    policy_path = tmp_path / "external-policy.json"
    put(bundle, "tool.py", "runner")
    put(receipt, "tool.py", "runner")
    hashes = {"tool.py": sha256(bundle / "tool.py")}
    identity = {
        "head": "a" * 40, "head_tree": "b" * 40, "branch": "synthetic",
        "status": [], "index_diff_empty": True,
        "baseline": {"path": "/baseline", "sha256": "c" * 64, "verified_paths": 415},
        "interpreter": {"path": python, "realpath": python, "version": "3.12.3", "sha256": "d" * 64},
        "candidates": {"tool.py": "e" * 64}, "executables": {"/tool": "f" * 64},
    }
    policy = {
        "version": 2, "authority": "implementation-candidate", "repo": "/repo",
        "identity": {"isolation": identity, "fixture": identity,
                     "benchmark": {**identity, "benchmark_inputs": {"/dataset": "e" * 64}}}, "runners": hashes, "drivers": hashes,
        "profiles": {
            "fixture": {"commands": [{**spec, "step": name}
                                     for name in ("fixture-tests", "fixture", "dependent")],
                        "identities": ["synthetic::test_fixture"], "count": 1},
            "isolation": {"commands": [spec], "identities": [], "count": 265},
            "benchmark": {"commands": [{**spec, "step": name} for name in ("producer", "validator")],
                          "identities": [], "count": 0},
        },
    }
    put(tmp_path, policy_path.name, policy)
    put(bundle, "runner-identity.json", hashes)
    put(receipt, "driver-identities.json", hashes)
    runner = [str(receipt / "run_gate.py"), "isolation", "--context", "implementation", "--state-dir", state,
              "--policy", str(policy_path.resolve()), "--policy-sha256", sha256(policy_path)]
    put(receipt, "runner.command.json", {
        "argv": [python, "-EB", "-X", "pycache_prefix=/tmp/citymind-r2-cache.synthetic", *runner],
        "environment": {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, "cwd": "/repo", "started": WHEN,
    })
    put(bundle, "provenance.json", {
        "version": 2, "profile": "isolation", "context": "implementation", "started": WHEN,
        "ended": WHEN, "runner_argv": runner, "runner_cwd": "/repo",
        "before": identity, "after": identity,
    })
    step = {"step": "isolation", "phase": "payload", "status": "PASS", "exit_code": 0,
            "started": WHEN, "ended": WHEN}
    rendered = ["/usr/bin/env", "-i", f"HOME={env['HOME']}", "/usr/bin/unshare", "--user",
                "--map-root-user", "--net", "/bin/bash", str(bundle / "network_preflight.sh"),
                "offline", python, "net:[123]", str(bundle / "isolation.network"), *argv]
    command = {"step": "isolation", "cwd": f"{state}/work", "started": WHEN,
               "argv": argv, "sanitized_command": shlex.join(rendered)}
    ids = [f"{modules[i % len(modules)]}::test_{i} PASSED" for i in range(265)]
    put(bundle, "isolation.stdout", "\n".join(ids) + "\n=== 265 passed in 1.0s ===\n")
    put(bundle, "isolation.stderr", "")
    put(bundle, "isolation.network", "preflight=PASS\n")
    free = 3 * 1024**3
    put(bundle, "disk.json", {"workspace_free_before": free, "workspace_free_after": free})
    result = {"version": 2, "profile": "isolation", "steps": [step], "integrity": True,
              "disk": {"free_bytes": free, "minimum_bytes": free, "pass": True},
              "intended_exit": 0, "status": "PASS", "benchmark": None, "failure_reason": None}
    return bundle, receipt, policy_path, result, [command]


def synthetic_profile(tmp_path, profile):
    from provenance import BENCHMARK, HISTORICAL

    bundle, receipt, policy, result, commands = synthetic_isolation(tmp_path)
    policy_value = json.loads(policy.read_text())
    policy_before = policy_value["identity"][profile]
    provenance_path = bundle / "provenance.json"
    provenance_record = json.loads(provenance_path.read_text())
    provenance_record.update(profile=profile, before=policy_before, after=policy_before)
    provenance_record["runner_argv"][1] = profile
    put(bundle, provenance_path.name, provenance_record)
    runner_path = receipt / "runner.command.json"
    runner_record = json.loads(runner_path.read_text())
    runner_record["argv"][5] = profile
    put(receipt, runner_path.name, runner_record)
    original = commands[0]
    rendered = shlex.split(original["sanitized_command"])
    prefix = rendered[:-len(original["argv"])]
    result["profile"] = profile

    if profile == "fixture":
        steps = [("fixture-tests", 0), ("fixture", 7)]
        result.update(status="FAIL", intended_exit=7)
    else:
        steps = [("producer", 0), ("validator", 0)]
        result["benchmark"] = {"observed": BENCHMARK, "expected": BENCHMARK, "match": True}

    result["steps"] = []
    commands = []
    for step, code in steps:
        spec = next(row for row in policy_value["profiles"][profile]["commands"] if row["step"] == step)
        args = ["/approved/python", "-c", step]
        spec["argv"] = args
        if step == "validator":
            args += ["--validate-output", str(bundle / "benchmark.json"), "--exit-code", "0"]
            spec["argv"] = [*args[:-3], "{BUNDLE}/benchmark.json", "--exit-code", "{PRODUCER_EXIT}"]
        result["steps"].append({
            "step": step, "phase": "payload", "status": "PASS" if code == 0 else "FAIL",
            "exit_code": code, "started": WHEN, "ended": WHEN,
        })
        command = {**original, "step": step, "argv": args, "sanitized_command":
                   shlex.join([*prefix[:-1], str(bundle / f"{step}.network"), *args])}
        if step == "validator":
            command.update(producer_exit_code=0, producer_sha256=BENCHMARK)
        commands.append(command)
        put(bundle, f"{step}.network", "preflight=PASS\n")
        put(bundle, f"{step}.stderr", "fixture stderr\n" if step == "fixture" else "")
        if step == "producer":
            output = bundle / "benchmark.json"
            output.write_bytes(HISTORICAL.read_bytes())
            output.chmod(0o600)
        else:
            put(bundle, f"{step}.stdout", {
                "fixture-tests": "synthetic::test_fixture PASSED\n=== 1 passed in 1.0s ===\n",
                "fixture": "fixture stdout\n",
            }.get(step, ""))
    if profile == "fixture":
        result["steps"].append({"step": "dependent", "status": "SKIPPED",
                                "exit_code": None, "reason": "dependency"})
    for path in bundle.glob("isolation.*"):
        path.unlink()
    put(tmp_path, policy.name, policy_value)
    runner_record["argv"][-1] = sha256(policy)
    provenance_record["runner_argv"] = runner_record["argv"][4:]
    put(receipt, runner_path.name, runner_record)
    put(bundle, provenance_path.name, provenance_record)
    return bundle, receipt, policy, result, commands


def test_positive_fixture_and_benchmark(tmp_path):
    for profile, expected in (("fixture", "EXPECTED_FIXTURE_FAILURE"), ("benchmark", "PASS")):
        path = tmp_path / profile
        path.mkdir(mode=0o700)
        bundle, receipt, policy, result, commands = synthetic_profile(path, profile)
        finish_synthetic(bundle, receipt, result, commands)
        assert verify_outcome(bundle, receipt, policy, sha256(policy)) == expected
def finish_synthetic(bundle, receipt, result, commands, *, observed=None, sealed=True):
    put(bundle, "run-result.json", result)
    put(bundle, "exit-codes.jsonl", "".join(json.dumps(s) + "\n" for s in result["steps"]))
    put(bundle, "commands.jsonl", "".join(json.dumps(c) + "\n" for c in commands))
    if sealed:
        reseal(bundle)
    exit_code = result["intended_exit"] if observed is None else observed
    put(receipt, "outer-receipt.json", {
        "version": 2, "bundle": str(bundle), "observed_exit": exit_code,
        "manifest_sha256": sha256(bundle / "SHA256SUMS") if sealed else None,
    })
    put(receipt, "runner.stdout", f"EVIDENCE_DIRECTORY={bundle}\n")
    put(receipt, "runner.exit.json", {"observed_exit": exit_code, "ended": WHEN})
    reseal(receipt)


@pytest.mark.parametrize("scenario", ["missing", "interrupted", "receipt", "contradiction", "digest"])
def test_run_semantics(tmp_path, scenario):
    if scenario == "digest":
        bundle, receipt, policy, result, commands = synthetic_profile(tmp_path, "benchmark")
    else:
        bundle, receipt, policy, result, commands = synthetic_isolation(tmp_path)
    if scenario == "interrupted":
        result.update(status="INTERRUPTED", intended_exit=143, steps=[])
    if scenario == "contradiction":
        result["steps"][0]["exit_code"] = 7
    if scenario == "digest":
        put(bundle, "benchmark.json", "substituted benchmark bytes")
        result["profile"] = "benchmark"
    finish_synthetic(bundle, receipt, result, commands,
                     observed=1 if scenario == "receipt" else None, sealed=scenario != "missing")
    if scenario in ("missing", "interrupted"):
        assert verify_outcome(bundle, receipt, policy, sha256(policy)) == (
            "INCOMPLETE" if scenario == "missing" else "INTERRUPTED")
    else:
        with pytest.raises(ValueError):
            verify_outcome(bundle, receipt, policy, sha256(policy))


def test_external_policy(tmp_path):
    bundle, receipt, policy, result, commands = synthetic_isolation(tmp_path)
    finish_synthetic(bundle, receipt, result, commands)
    assert verify_outcome(bundle, receipt, policy, sha256(policy)) == "PASS"
    with pytest.raises(ValueError, match="required"):
        verify_outcome(bundle, receipt)
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_outcome(bundle, receipt, policy, "0" * 64)


def test_duplicate_keys():
    from procedure import parse
    with pytest.raises(ValueError, match="duplicate JSON key"):
        parse('{"version": 2, "version": 1}')


def test_stale_bytecode(tmp_path):
    source = tmp_path / "disposable_cache_fixture.py"
    source.write_text('VALUE = "old"\n')
    py_compile.compile(str(source), doraise=True,
                       invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    source.write_text('VALUE = "new"\n')
    cache = tmp_path / "fresh-cache"
    cache.mkdir(mode=0o700)
    result = subprocess.run(
        [sys.executable, "-EB", "-X", f"pycache_prefix={cache}", "-c",
         "import disposable_cache_fixture as fixture; print(fixture.VALUE)"],
        cwd=tmp_path, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        capture_output=True, text=True, check=True,
    )
    assert result.stdout == "new\n"


def test_fixture_ledger_contract(tmp_path, monkeypatch):
    import run_gate

    evidence = tmp_path / "bundle"
    evidence.mkdir(mode=0o700)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    monkeypatch.setattr(run_gate, "capture", lambda *_: {"identity": "fixture"})
    monkeypatch.setattr(run_gate, "verify_evidence_root", lambda _: None)
    monkeypatch.setattr(run_gate, "HEADROOM", 0)
    calls = []

    def execute(argv, *, cwd, env, stdout, stderr, check):
        calls.append((argv, cwd, env))
        assert not check
        Path(argv[9]).write_text("preflight=PASS\n")
        if len(calls) == 1:
            return subprocess.CompletedProcess(argv, 0)
        stdout.write("fixture stdout\n")
        stderr.write("fixture stderr\n")
        return subprocess.CompletedProcess(argv, 7)

    monkeypatch.setattr(run_gate.subprocess, "run", execute)
    approved_tools = {name: sha256(TOOLS / name) for name in run_gate.TOOLS}
    assert run_gate.run("fixture", "implementation", evidence, state,
                        {"identity": "fixture"}, approved_tools) == 7
    commands = [json.loads(row) for row in (evidence / "commands.jsonl").read_text().splitlines()]
    result = json.loads((evidence / "run-result.json").read_text())
    assert len(calls) == len(commands) == 2
    for (argv, cwd, env), command in zip(calls, commands, strict=True):
        assert argv[10:] == command["argv"]
        assert str(cwd) == command["cwd"] == str(state / "work")
        assert env["HOME"] == str(state / "home")
    assert result["status"] == "FAIL"
    assert result["steps"][-1] == {"step": "dependent", "status": "SKIPPED",
                                   "reason": "dependency", "exit_code": None}
    assert (evidence / "fixture.stdout").read_text() == "fixture stdout\n"
    assert (evidence / "fixture.stderr").read_text() == "fixture stderr\n"


@pytest.mark.parametrize("case", ["SC8", "SC12", "SC13", "SC14", "SC17"])
def test_procedure_regression(tmp_path, case):
    if case in {"SC8", "SC12"}:
        bundle, receipt, policy, result, commands = synthetic_profile(tmp_path, "fixture")
    else:
        bundle, receipt, policy, result, commands = synthetic_isolation(tmp_path)
    if case == "SC8":
        result["steps"][1] = {"step": "fixture", "status": "SKIPPED",
                              "exit_code": None, "reason": "dependency"}
        result["intended_exit"] = 1
        commands.pop()
    elif case == "SC12":
        spec = json.loads(policy.read_text())["profiles"]["fixture"]["commands"][-1]
        args = spec["argv"]
        wrapper = shlex.split(commands[-1]["sanitized_command"])[:-len(commands[-1]["argv"])]
        wrapper[-1] = str(bundle / "dependent.network")
        commands.append({**commands[-1], "step": "dependent", "argv": args,
                         "sanitized_command": shlex.join(wrapper + args)})
    elif case == "SC13":
        command = commands[0]
        original = command["argv"]
        command["argv"] = original[:4]
        command["sanitized_command"] = shlex.join(
            shlex.split(command["sanitized_command"])[:-len(original)] + command["argv"])
        put(bundle, "isolation.stdout", "=== 33 passed in 1.0s ===\n")
    elif case == "SC14":
        put(bundle, "tool.py", "substituted runner")
        put(bundle, "runner-identity.json", {"tool.py": sha256(bundle / "tool.py")})
    elif case == "SC17":
        result["unexpected"] = True
    finish_synthetic(bundle, receipt, result, commands)
    with pytest.raises(ValueError):
        verify_outcome(bundle, receipt, policy, sha256(policy))


@pytest.mark.parametrize("case", ["receipt-swap", "policy-substitution", "wrong-profile",
                                 "wrong-order", "wrong-env", "wrong-cwd", "duplicate-coverage",
                                 "missing-coverage", "extra-coverage", "missing-stream",
                                 "bool-exit", "wrong-driver", "nested-field", "invalid-time"])
def test_strict_procedure(tmp_path, case):
    bundle, receipt, policy, result, commands = synthetic_isolation(tmp_path)
    digest = sha256(policy)
    finish_synthetic(bundle, receipt, result, commands)
    if case == "receipt-swap":
        other = tmp_path / "other"
        other.mkdir(mode=0o700)
        _, other_receipt, other_policy, other_result, other_commands = synthetic_isolation(other)
        finish_synthetic(other / "bundle", other_receipt, other_result, other_commands)
        assert verify_outcome(other / "bundle", other_receipt, other_policy, sha256(other_policy)) == "PASS"
        receipt = other_receipt
    elif case == "policy-substitution":
        replacement = json.loads(policy.read_text())
        replacement["authority"] = "approved"
        put(tmp_path, policy.name, replacement)
    else:
        text = (bundle / "isolation.stdout").read_text().splitlines()
        if case == "wrong-profile":
            result["profile"] = "fixture"
        elif case == "wrong-order":
            commands[0]["argv"][-2:] = commands[0]["argv"][-2:][::-1]
            args = shlex.split(commands[0]["sanitized_command"])
            commands[0]["sanitized_command"] = shlex.join([*args[:-2], *args[-2:][::-1]])
        elif case == "wrong-env":
            commands[0]["sanitized_command"] = commands[0]["sanitized_command"].replace(
                "HOME=/tmp/", "HOME=/wrong/")
        elif case == "wrong-cwd":
            commands[0]["cwd"] += "-bogus"
        elif case in {"duplicate-coverage", "missing-coverage", "extra-coverage"}:
            if case == "duplicate-coverage":
                text[1] = text[0]
            elif case == "missing-coverage":
                del text[1]
            else:
                text.insert(1, "other.py::test_extra PASSED")
            put(bundle, "isolation.stdout", "\n".join(text) + "\n")
        elif case == "missing-stream":
            (bundle / "isolation.stderr").unlink()
        elif case == "bool-exit":
            result["steps"][0]["exit_code"] = False
        elif case == "wrong-driver":
            put(receipt, "tool.py", "different driver")
        elif case == "nested-field":
            result["disk"]["extra"] = True
        elif case == "invalid-time":
            commands[0]["started"] = "invalid"
        for path in (bundle, receipt):
            (path / "SHA256SUMS").unlink()
        finish_synthetic(bundle, receipt, result, commands)
    with pytest.raises(ValueError):
        verify_outcome(bundle, receipt, policy, digest)


def test_runner_policy_arguments_bind_to_verifier(tmp_path):
    for case in ("legacy", "path", "digest"):
        directory = tmp_path / case
        directory.mkdir()
        bundle, receipt, policy, result, commands = synthetic_isolation(directory)
        command = json.loads((receipt / "runner.command.json").read_text())
        if case == "legacy":
            del command["argv"][10:]
        elif case == "path":
            command["argv"][11] = str(directory / "replacement.json")
        else:
            command["argv"][13] = "0" * 64
        provenance = json.loads((bundle / "provenance.json").read_text())
        provenance["runner_argv"] = command["argv"][4:]
        put(receipt, "runner.command.json", command)
        put(bundle, "provenance.json", provenance)
        finish_synthetic(bundle, receipt, result, commands)
        with pytest.raises(ValueError, match="runner invocation differs"):
            verify_outcome(bundle, receipt, policy, sha256(policy))


@pytest.fixture
def runner_startup(tmp_path, monkeypatch):
    import run_gate

    _, _, policy, _, _ = synthetic_isolation(tmp_path)
    root = tmp_path / "repo"
    tools = root / "scripts"
    tools.mkdir(parents=True)
    for name in run_gate.TOOLS:
        (tools / name).write_bytes((TOOLS / name).read_bytes())
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    cache = tmp_path / "cache"
    cache.mkdir(mode=0o700)
    state = tmp_path / "citymind-i1-state.synthetic"
    state.mkdir(mode=0o700)
    value = json.loads(policy.read_text())
    value["repo"] = str(root)
    value["runners"] = value["drivers"] = {name: sha256(tools / name) for name in run_gate.TOOLS}
    expected = value["identity"]["fixture"]
    put(tmp_path, policy.name, value)
    argv = [str(tools / "run_gate.py"), "fixture", "--context", "implementation",
            "--state-dir", str(state), "--policy", str(policy), "--policy-sha256", sha256(policy)]
    startup = SimpleNamespace(argv=argv, executable=sys.executable, version_info=(3, 12, 3),
                              flags=SimpleNamespace(ignore_environment=True),
                              dont_write_bytecode=True, pycache_prefix=str(cache))
    monkeypatch.chdir(root)
    monkeypatch.setattr(run_gate, "__file__", str(tools / "run_gate.py"))
    for name, item in {"ROOT": root, "EVIDENCE_ROOT": evidence, "PYTHON": Path(sys.executable),
                       "sys": startup, "HEADROOM": 0, "STARTUP_ENV": dict(os.environ)}.items():
        monkeypatch.setattr(run_gate, name, item)
    monkeypatch.setattr(run_gate, "verify_evidence_root", lambda _: None)
    monkeypatch.setattr(run_gate, "capture", lambda *_: expected)
    monkeypatch.setattr(run_gate.signal, "signal", lambda *_: None)
    monkeypatch.setattr(run_gate.os, "umask", lambda *_: None)
    return run_gate, startup, evidence, policy, value, expected, state, tools


@pytest.mark.parametrize("case", [
    "missing-policy", "missing-digest", "nonhex", "short", "uppercase", "digest", "inside",
    "sibling", "stale", "dirty", "profile-missing", "profile-different", "tool-bytes",
    "tool-set", "repo", "cache", "state",
])
def test_direct_runner_rejects_before_allocation(runner_startup, monkeypatch, case):
    runner, startup, evidence, policy, value, expected, state, tools = runner_startup
    monkeypatch.setattr(runner, "run", lambda *_: pytest.fail("workload dispatch reached"))
    if case == "missing-policy":
        del startup.argv[6:8]
    elif case == "missing-digest":
        del startup.argv[8:]
    elif case in {"nonhex", "short", "uppercase", "digest"}:
        startup.argv[-1] = {"nonhex": "z" * 64, "short": "a", "uppercase": "A" * 64,
                            "digest": "0" * 64}[case]
    elif case == "inside":
        inside = tools / policy.name
        inside.write_bytes(policy.read_bytes())
        startup.argv[7] = str(inside)
    elif case in {"sibling", "stale"}:
        observed = {**expected, "head": "1" * 40}
        if case == "stale":
            observed["head_tree"] = "2" * 40
        monkeypatch.setattr(runner, "capture", lambda *_: observed)
    elif case == "tool-bytes":
        (tools / "procedure.py").write_text("changed")
    elif case == "cache":
        startup.pycache_prefix = None
    elif case == "state":
        (state / "unexpected").touch()
    else:
        if case == "dirty":
            value["identity"]["fixture"] = {**expected, "status": [" M candidate"]}
        elif case == "profile-missing":
            del value["identity"]["fixture"]
        elif case == "profile-different":
            value["identity"]["fixture"] = {**expected, "candidates": {"other": "a" * 64}}
        elif case == "tool-set":
            del value["runners"]["procedure.py"]
        elif case == "repo":
            value["repo"] = "/another-repo"
        put(policy.parent, policy.name, value)
        startup.argv[-1] = sha256(policy)
    with pytest.raises(SystemExit) as failure:
        runner.main()
    assert failure.value.code == (2 if case.startswith("missing-") else 1)
    assert not list(evidence.iterdir())


@pytest.mark.parametrize("case", ["authorized", "between-checks", "post-run", "direct-mismatch"])
def test_runner_capture_continuity(runner_startup, monkeypatch, case):
    runner, startup, evidence, _, value, expected, state, _ = runner_startup
    startup.argv[1] = "isolation"
    expected = value["identity"]["isolation"]
    changed = {**expected, "head": "1" * 40}
    calls = []

    def dispatch(argv, **kwargs):
        calls.append(argv)
        Path(argv[9]).write_text("preflight=PASS\n")
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(runner.subprocess, "run", dispatch)
    if case == "direct-mismatch":
        with pytest.raises(ValueError, match="provenance differs"):
            runner.run("isolation", "implementation", evidence, state, changed, value["runners"])
        assert not calls and not list(evidence.iterdir())
        return
    snapshots = iter({
        "authorized": [expected, expected, expected],
        "between-checks": [expected, changed],
        "post-run": [expected, expected, changed],
    }[case])
    monkeypatch.setattr(runner, "capture", lambda *_: next(snapshots))
    if case == "between-checks":
        with pytest.raises(SystemExit) as failure:
            runner.main()
        assert failure.value.code == 1
        assert not calls
        return
    assert runner.main() == (0 if case == "authorized" else 1)
    (created,) = evidence.iterdir()
    verify(created)
    record = json.loads((created / "provenance.json").read_text())
    result = json.loads((created / "run-result.json").read_text())
    assert record["runner_argv"] == startup.argv
    assert len(calls) == 1
    assert result["integrity"] is (case == "authorized")


def test_profile_driver_checks_unselected_identity_before_allocation(runner_startup, monkeypatch):
    _, _, evidence, policy, value, _, _, tools = runner_startup
    import validate_r1

    monkeypatch.setattr(validate_r1, "EVIDENCE_ROOT", evidence)
    monkeypatch.setattr(validate_r1, "ROOT", Path(value["repo"]))
    monkeypatch.setattr(validate_r1, "TOOLS", tools)
    monkeypatch.setattr(validate_r1, "DRIVERS", tuple(value["drivers"]))
    monkeypatch.setattr(validate_r1, "verify_evidence_root", lambda _: None)
    monkeypatch.setattr(validate_r1, "STARTUP_ENV", dict(os.environ))
    monkeypatch.setattr(validate_r1, "sys", SimpleNamespace(
        argv=["validate_r1", "fixture", "--context", "implementation", "--policy", str(policy),
              "--policy-sha256", sha256(policy)],
        flags=SimpleNamespace(ignore_environment=True), dont_write_bytecode=True,
        pycache_prefix=str(policy.parent / "cache"),
    ))
    def capture(_, profile):
        identity = value["identity"][profile]
        return {**identity, "head": "1" * 40} if profile == "benchmark" else identity

    monkeypatch.setattr(validate_r1, "provenance", capture)
    with pytest.raises(SystemExit) as failure:
        validate_r1.main()
    assert failure.value.code == 1
    assert not list(evidence.iterdir())


@pytest.mark.parametrize("case", ["valid", "reappeared", "denied", "file", "symlink",
                                  "owner", "mode", "contents", "access-acl", "default-acl"])
def test_retained_disposition(tmp_path, monkeypatch, case):
    import validate_r2

    absent = tmp_path / "absent"
    present = tmp_path / "present"
    present.mkdir(mode=0o700)
    original_lstat = Path.lstat
    size = original_lstat(present).st_size
    if case == "reappeared":
        absent.mkdir()
    elif case == "file":
        present.rmdir()
        present.touch()
    elif case == "symlink":
        present.rmdir()
        present.symlink_to(tmp_path, target_is_directory=True)
    elif case == "mode":
        present.chmod(0o755)
    elif case == "contents":
        (present / "entry").touch()

    def lstat(path, *args, **kwargs):
        if path == absent and case == "denied":
            raise PermissionError(errno.EACCES, "denied")
        info = original_lstat(path, *args, **kwargs)
        if path == present:
            return SimpleNamespace(st_mode=info.st_mode, st_size=info.st_size,
                                   st_uid=1001 if case == "owner" else 1000, st_gid=1000)
        return info

    monkeypatch.setattr(Path, "lstat", lstat)
    monkeypatch.setattr(validate_r2, "ABSENT_RETAINED_STATES", (absent,))
    monkeypatch.setattr(validate_r2, "RETAINED_STATES", (present,))
    attrs = {"access-acl": ["system.posix_acl_access"], "default-acl": [validate_r2.DEFAULT_ACL]}
    monkeypatch.setattr(validate_r2.os, "listxattr", lambda *_, **__: attrs.get(case, []))
    monkeypatch.setattr(validate_r2.os, "getxattr", lambda *_, **__: b"unapproved")
    if case == "valid":
        assert validate_r2.retained_state_bytes() == size
    else:
        with pytest.raises((ValueError, PermissionError)):
            validate_r2.retained_state_bytes()


def test_clean_provenance_checkpoint_and_inventory(tmp_path, monkeypatch):
    import provenance

    repo = tmp_path / "repo"
    repo.mkdir()
    git_environment = {
        "PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid", "GIT_COMMITTER_NAME": "Fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    }

    def git(*args):
        return subprocess.check_output(["/usr/bin/git", *args], cwd=repo, env=git_environment).strip()

    for name in ("src", "tests/evidence", "scripts/evidence", "docs"):
        (repo / name).mkdir(parents=True, exist_ok=True)
    (repo / ".gitignore").write_text("scripts/evidence/ignored.py\n")
    for name in ("EVIDENCE_ENGINEERING_RUNBOOK", "AGENT_ENGINEERING_PROTOCOL", "PACKAGE_04_OPEN_FINDINGS_REGISTER"):
        (repo / "docs" / f"{name}.md").touch()
    (repo / "tests/evidence/test_evidence.py").touch()
    candidate = repo / "scripts/evidence/tool.py"
    candidate.write_text("original")
    baseline = tmp_path / "source-test.sha256"
    files = []
    for index in range(415):
        file = repo / "src" / f"source_{index}.py"
        file.touch()
        files.append(f"{sha256(file)}  {file.relative_to(repo)}\n")
    baseline.write_text("".join(files))
    monkeypatch.setattr(provenance, "BASELINE", baseline)
    monkeypatch.setattr(provenance, "BASELINE_DIGEST", sha256(baseline))
    monkeypatch.setattr(provenance, "STARTUP_ENV", git_environment)
    hash_file = provenance.sha256
    monkeypatch.setattr(provenance, "sha256", lambda p: (
        "0" * 64 if str(p) in ("/usr/bin/unshare", "/bin/bash", "/usr/sbin/ip", "/usr/bin/readlink")
        else hash_file(p)
    ))
    git("init", "--initial-branch", provenance.PINNED_BRANCH)
    git("add", ".")
    git("commit", "-m", "baseline")
    git("commit", "--allow-empty", "-m", "approved")
    approved = provenance.capture(repo, "fixture")
    git("commit", "--amend", "-m", "same-tree sibling")
    sibling = provenance.capture(repo, "fixture")
    assert sibling["head_tree"] == approved["head_tree"]
    assert sibling["head"] != approved["head"]
    assert sibling["candidates"] == approved["candidates"]

    candidate.write_text("changed")
    with pytest.raises(ValueError, match="worktree"):
        provenance.capture(repo, "fixture")
    git("add", str(candidate))
    with pytest.raises(ValueError, match="staged"):
        provenance.capture(repo, "fixture")
    git("restore", "--staged", str(candidate))
    candidate.write_text("original")
    untracked = repo / "untracked"
    untracked.touch()
    with pytest.raises(ValueError, match="worktree"):
        provenance.capture(repo, "fixture")
    untracked.unlink()
    (candidate.parent / "ignored.py").touch()
    observed = provenance.capture(repo, "fixture")
    assert observed["status"] == []
    assert set(observed["candidates"]) - set(sibling["candidates"]) == {"scripts/evidence/ignored.py"}
    git("branch", "-m", "wrong-branch")
    with pytest.raises(ValueError, match="branch"):
        provenance.capture(repo, "fixture")


def test_historical_and_candidate_manifests(tmp_path, monkeypatch):
    import validate_r2

    evidence = tmp_path / "evidence"
    evidence.mkdir()
    predecessor = evidence / "predecessor"
    predecessor.mkdir(mode=0o700)
    implementation = tmp_path / "implementation"
    implementation.mkdir()
    source = tmp_path / "checkout"
    source.mkdir()
    put(predecessor, "payload", "sealed")
    reseal(predecessor)
    put(implementation, "historical-manifests.json", {"predecessor": sha256(predecessor / "SHA256SUMS")})
    put(implementation, "unsealed-identities.json", {})
    put(source, "candidate", "implementation")
    put(implementation, "candidate-final.sha256", f"{sha256(source / 'candidate')}  candidate\n")
    monkeypatch.setattr(validate_r2, "EVIDENCE_ROOT", evidence)
    monkeypatch.setattr(validate_r2, "ROOT", source)
    validate_r2.verify_historical(implementation)
    manifest = implementation / "candidate-final.sha256"
    assert validate_r2.frozen_manifest(implementation, sha256(manifest)) == {
        "candidate": sha256(source / "candidate")
    }
    with pytest.raises(ValueError, match="manifest digest mismatch"):
        validate_r2.frozen_manifest(implementation, "0" * 64)
    put(predecessor, "payload", "sealeD")
    with pytest.raises(ValueError, match="payload"):
        validate_r2.verify_historical(implementation)


def test_starting_directory_inventory(tmp_path, monkeypatch):
    import validate_r2

    historical = {f"historical-{index}" for index in range(63)}
    starting = {f"r2-{index}" for index in range(8)}
    monkeypatch.setattr(validate_r2, "EVIDENCE_ROOT", tmp_path)
    for name in historical | starting:
        (tmp_path / name).mkdir()
    validate_r2.verify_starting_inventory(historical, {}, starting)
    with pytest.raises(ValueError, match="initial evidence inventory"):
        validate_r2.verify_starting_inventory(historical, {}, starting - {"r2-0"})
    with pytest.raises(ValueError, match="initial evidence inventory"):
        validate_r2.verify_starting_inventory(historical, {}, (starting - {"r2-0"}) | {"unknown"})
