"""Fixtures for the I1 evidence tools, independent of application tests."""

import json
import os
import tempfile
from pathlib import Path
import subprocess
import sys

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


@pytest.mark.parametrize("scenario", ["missing", "interrupted", "receipt", "contradiction", "digest"])
def test_run_semantics(tmp_path, scenario):
    bundle = tmp_path / "bundle"
    receipt = tmp_path / "receipt"
    bundle.mkdir(mode=0o700)
    receipt.mkdir(mode=0o700)
    benchmark = scenario == "digest"
    profile = "benchmark" if benchmark else "isolation"
    steps = []
    commands = []
    for name in (("producer", "validator") if benchmark else ()):
        steps.append({"step": name, "phase": "payload", "status": "PASS", "exit_code": 0})
        commands.append({"step": name})
        put(bundle, "benchmark.json" if name == "producer" else f"{name}.stdout", "")
        put(bundle, f"{name}.stderr", "")
        put(bundle, f"{name}.network", "preflight=PASS\n")
    free = 3 * 1024**3
    put(bundle, "exit-codes.jsonl", "".join(json.dumps(s) + "\n" for s in steps))
    put(bundle, "commands.jsonl", "".join(json.dumps(c) + "\n" for c in commands))
    put(bundle, "provenance.json", {"profile": profile, "before": {}, "after": {}})
    put(bundle, "disk.json", {"workspace_free_after": free})
    result = {"version": 1, "profile": profile, "steps": steps, "integrity": True,
              "disk": {"free_bytes": free, "minimum_bytes": free, "pass": True},
              "intended_exit": 143, "status": "INTERRUPTED", "benchmark": None,
              "failure_reason": None}
    if scenario == "contradiction":
        result.update(status="PASS", intended_exit=0)
    if benchmark:
        from provenance import BENCHMARK
        result.update(status="PASS", intended_exit=0, benchmark={
            "expected": BENCHMARK, "observed": sha256(bundle / "benchmark.json"), "match": False})
    put(bundle, "run-result.json", result)
    if scenario != "missing":
        reseal(bundle)
    put(receipt, "outer-receipt.json", {"version": 1, "bundle": str(bundle),
        "observed_exit": 0 if scenario == "receipt" else result["intended_exit"],
        "manifest_sha256": sha256(bundle / "SHA256SUMS") if scenario != "missing" else None})
    reseal(receipt)
    if scenario in ("missing", "interrupted"):
        assert verify_outcome(bundle, receipt) == ("INCOMPLETE" if scenario == "missing" else "INTERRUPTED")
    else:
        with pytest.raises(ValueError, match="mismatch|contradicts"):
            verify_outcome(bundle, receipt)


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
    assert run_gate.run("fixture", "implementation", evidence, state) == 7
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
