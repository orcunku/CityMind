#!/usr/bin/env python3
"""Capture reproducible evidence for approved CityMind offline gates."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

from verify_manifest import seal, sha256


from provenance import BENCHMARK, EVIDENCE_ROOT, STARTUP_ENV, capture, verify_evidence_root
from procedure import load_policy


TOOLS = ("run_gate.py", "network_preflight.sh", "verify_manifest.py", "provenance.py", "procedure.py")
HEADROOM = 3 * 1024**3
ROOT = Path("/workspaces/CityMind")
PYTHON = ROOT / ".venv-multiprovider/bin/python"
UNSHARE = "/usr/bin/unshare"


class Interrupted(Exception):
    pass


def interrupt(signum, _frame):
    raise Interrupted(signum)



def timestamp():
    return datetime.now(timezone.utc).isoformat()


def verify_tools(directory, identities):
    for name, digest in identities.items():
        path = directory / name
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or sha256(path) != digest
        ):
            raise ValueError(f"runner or helper changed after capture: {name}")


def private_file(path):
    stream = path.open("x", encoding="utf-8")
    os.fchmod(stream.fileno(), 0o600)
    return stream


def save(path, text):
    with private_file(path) as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())


def run(profile, context, evidence, state, expected, approved_tools):
    initial = capture(ROOT, profile)
    if initial != expected:
        raise ValueError("repository provenance differs from policy")
    started = timestamp()
    provenance = {"version": 2, "profile": profile, "context": context, "started": started,
                  "runner_argv": sys.argv, "runner_cwd": os.getcwd(), "before": initial}
    save(evidence / "provenance-before.json", json.dumps(provenance, indent=2) + "\n")
    artifacts = set(TOOLS) | {"provenance-before.json"}
    identities = {}
    for name in TOOLS:
        source = Path(__file__).parent / name
        if source.is_symlink() or not source.is_file():
            raise ValueError(f"invalid implementation artifact: {source}")
        payload = source.read_bytes()
        with (evidence / name).open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(payload)
        identities[name] = sha256(evidence / name)
        if sha256(source) != identities[name] or identities[name] != approved_tools[name]:
            raise ValueError(f"source changed while capturing: {source}")
    save(evidence / "runner-identity.json", json.dumps(identities, indent=2) + "\n")
    artifacts.add("runner-identity.json")

    for name in ("home", "tmp", "work", "cache"):
        (state / name).mkdir(mode=0o700)
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(state / "home"),
        "TMPDIR": str(state / "tmp"),
        "PYTHONPATH": f"{ROOT / 'src'}:{ROOT / 'tests/unit'}",
        "PYTHON_DOTENV_DISABLED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "CITYMIND_OBSERVABILITY_ENABLED": "false",
        "CITYMIND_SECURITY_EVAL_ENABLED": "false",
        "HF_HUB_OFFLINE": "1",
        "TRANSFORMERS_OFFLINE": "1",
        "HF_DATASETS_OFFLINE": "1",
        "ANONYMIZED_TELEMETRY": "False",
        "HF_HUB_DISABLE_TELEMETRY": "1",
        "CITYMIND_DB_PATH": str(state / "incidents.db"),
        "CITYMIND_INVESTIGATION_DB_PATH": str(state / "history.db"),
        "CITYMIND_CHROMA_PATH": str(state / "chroma"),
    }
    cwd = state / "work"
    python = [str(PYTHON), "-B", "-X", f"pycache_prefix={state / 'cache'}", "-W", "error"]
    host_namespace = os.readlink("/proc/self/ns/net")

    def record(stream, **entry):
        stream.write(json.dumps(entry) + "\n")
        stream.flush()
        os.fsync(stream.fileno())

    def step(name, command, *, dependency=None, output=None, extra=None, mode="offline"):
        if dependency is not None and dependency != 0:
            record(results, step=name, status="SKIPPED", reason="dependency", exit_code=None)
            return dependency
        verify_tools(evidence, identities)
        if shutil.disk_usage(ROOT).free < HEADROOM:
            record(results, step=name, status="SKIPPED", reason="disk headroom", exit_code=None)
            return 1
        stdout_name = output or f"{name}.stdout"
        stderr_name = f"{name}.stderr"
        network_name = f"{name}.network"
        wrapped = [
            UNSHARE, "--user", "--map-root-user", "--net", "/bin/bash",
            str(evidence / "network_preflight.sh"), mode, str(PYTHON),
            host_namespace, str(evidence / network_name), *command,
        ]
        rendered = ["/usr/bin/env", "-i", *(f"{key}={value}" for key, value in env.items()), *wrapped]
        started = timestamp()
        record(commands, step=name, cwd=str(cwd), started=started, argv=command,
               sanitized_command=shlex.join(rendered), **(extra or {}))
        # The helper writes to a pre-created private file before launching the payload.
        save(evidence / network_name, "")
        artifacts.update((stdout_name, stderr_name, network_name))
        with private_file(evidence / stdout_name) as stdout, private_file(evidence / stderr_name) as stderr:
            try:
                status = subprocess.run(wrapped, cwd=cwd, env=env, stdout=stdout, stderr=stderr, check=False).returncode
            except OSError as error:
                record(results, step=name, status="FAIL", phase="launch", exit_code=None,
                       error=str(error), started=started, ended=timestamp())
                return 1
            for stream in (stdout, stderr):
                stream.flush()
                os.fsync(stream.fileno())
            preflight_passed = "preflight=PASS" in (evidence / network_name).read_text().splitlines()
            record(results, step=name, exit_code=status,
                   phase=("payload" if preflight_passed else
                          "setup" if not (evidence / network_name).stat().st_size else "preflight"),
                   status="PASS" if status == 0 and preflight_passed else "FAIL",
                   started=started, ended=timestamp())
            status = status or int(not preflight_passed)
        return status

    artifacts.update(("commands.jsonl", "exit-codes.jsonl", "disk.json"))
    before = shutil.disk_usage(ROOT).free
    benchmark = None
    status = 1
    interrupted = False
    failure_reason = None
    with private_file(evidence / "commands.jsonl") as commands, private_file(evidence / "exit-codes.jsonl") as results:
        try:
            if profile == "fixture":
                status = step("fixture-tests", python + [
                    "-m", "pytest", "-p", "no:cacheprovider", "-v",
                    str(ROOT / "tests/evidence"),
                ])
                failure = step("fixture", python + [
                    "-c",
                    "import sys; print('fixture stdout'); print('fixture stderr', file=sys.stderr); sys.exit(7)",
                ], dependency=status)
                step("dependent", python + ["-c", "print('unexpected')"], dependency=failure)
                status = status or failure
            else:
                modules = (
                    "llm_config", "llm_config_security", "llm_factory", "llm_provider_isolation",
                    "groq_provider", "groq_bound_transport", "llm_lifecycle_contract",
                    "llm_structured", "llm_graph_integration",
                )
                if profile == "isolation":
                    status = step("isolation", python + [
                        "-m", "pytest", f"--confcutdir={ROOT}", "-p", "no:cacheprovider", "-v", "--tb=short",
                        *(str(ROOT / "tests/unit" / f"test_{name}.py") for name in modules),
                    ])
                else:
                    producer = python + ["-m", "citymind.evaluation.package03"]
                    status = step("producer", producer, output="benchmark.json")
                    output = evidence / "benchmark.json"
                    digest = sha256(output) if output.is_file() else None
                    benchmark = {"expected": BENCHMARK, "observed": digest, "match": digest == BENCHMARK}
                    if status == 0 and digest is not None:
                        validation = step("validator", producer + [
                            "--validate-output", str(output), "--exit-code", str(status),
                        ], extra={"producer_exit_code": status, "producer_sha256": digest})
                        status = status or validation or int(digest != BENCHMARK)
                    else:
                        status = status or 1
                        step("validator", producer, dependency=status)
        except Interrupted as error:
            interrupted = True
            status = 128 + error.args[0]
        except (OSError, ValueError) as error:
            failure_reason = str(error)
            status = 1
    after = shutil.disk_usage(ROOT).free
    save(evidence / "disk.json", json.dumps({"workspace_free_before": before, "workspace_free_after": after}) + "\n")
    integrity = False
    final = None
    try:
        verify_tools(evidence, identities)
        verify_evidence_root(EVIDENCE_ROOT)
        final = capture(ROOT, profile)
        integrity = final == initial
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        failure_reason = str(error)
    provenance.update(ended=timestamp(), after=final)
    save(evidence / "provenance.json", json.dumps(provenance, indent=2) + "\n")
    steps = [json.loads(line) for line in (evidence / "exit-codes.jsonl").read_text().splitlines()]
    status = status or int(after < HEADROOM or not integrity)
    result = {
        "version": 2, "profile": profile, "status": "INTERRUPTED" if interrupted else ("FAIL" if status else "PASS"),
        "intended_exit": status, "steps": steps, "benchmark": benchmark,
        "failure_reason": failure_reason, "integrity": integrity,
        "disk": {"free_bytes": after, "minimum_bytes": HEADROOM, "pass": after >= HEADROOM},
    }
    save(evidence / "run-result.json", json.dumps(result, indent=2) + "\n")
    artifacts.update(("provenance.json", "run-result.json"))
    if {path.name for path in evidence.iterdir()} != artifacts:
        raise ValueError("unexpected evidence artifact")
    seal(evidence)
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("fixture", "isolation", "benchmark"))
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--context", required=True, choices=("implementation", "owner", "independent"))
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--policy-sha256", required=True)
    args = parser.parse_args()
    if dict(os.environ) != STARTUP_ENV or not sys.flags.ignore_environment or not sys.dont_write_bytecode:
        parser.exit(1, "use the sanitized outer invocation documented in the runbook\n")
    if Path(sys.executable) != PYTHON or sys.version_info[:3] != (3, 12, 3) or Path.cwd() != ROOT:
        parser.exit(1, "unexpected interpreter or invocation directory\n")
    os.umask(0o077)
    try:
        verify_evidence_root(EVIDENCE_ROOT)
    except (OSError, ValueError) as error:
        parser.exit(1, f"invalid evidence root: {error}\n")
    if shutil.disk_usage(ROOT).free < HEADROOM:
        parser.exit(1, "insufficient workspace headroom\n")
    try:
        tools = Path(__file__).absolute().parent
        policy = load_policy(args.policy, args.policy_sha256, EVIDENCE_ROOT / "incoming-bundle", tools)
        if policy["repo"] != str(ROOT):
            raise ValueError("policy repository differs from runner repository")
        approved_tools = policy["runners"]
        if set(approved_tools) != set(TOOLS) or any(
            (tools / name).is_symlink() or not (tools / name).is_file()
            or sha256(tools / name) != approved_tools[name] for name in TOOLS
        ):
            raise ValueError("runner tools differ from policy")
        expected = policy["identity"][args.profile]
        if capture(ROOT, args.profile) != expected:
            raise ValueError("repository provenance differs from policy")
        if not sys.pycache_prefix:
            raise ValueError("runner startup requires a private cache prefix")
        cache = Path(sys.pycache_prefix)
        cache_info = cache.lstat()
        if (cache.resolve(strict=True) != cache or not stat.S_ISDIR(cache_info.st_mode)
                or cache_info.st_uid != os.getuid() or stat.S_IMODE(cache_info.st_mode) != 0o700):
            raise ValueError("invalid private cache prefix")
        state = args.state_dir
        info = state.lstat()
        if (state.parent not in (Path("/tmp"), cache.parent)
                or not state.name.startswith("citymind-i1-state.")
                or state.resolve() != state or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700 or any(state.iterdir())):
            raise ValueError("invalid driver-owned state directory")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"runner authorization failed: {error}\n")
    evidence = Path(tempfile.mkdtemp(prefix=f"p04b3-i1-r2-{args.context}-{args.profile}.", dir=EVIDENCE_ROOT))
    evidence.chmod(0o700)
    print(f"EVIDENCE_DIRECTORY={evidence}", flush=True)
    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    try:
        return run(args.profile, args.context, evidence, state, expected, approved_tools)
    except Interrupted as error:
        parser.exit(128 + error.args[0], "interrupted before bundle could seal\n")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"capture failed before bundle could seal: {error}\n")


if __name__ == "__main__":
    sys.exit(main())
