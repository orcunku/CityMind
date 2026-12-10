"""Owner-operated offline R2 validation and terminal evidence receipt."""

import argparse
import errno
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

from procedure import fields, instant, load_policy, parse
from provenance import EVIDENCE_ROOT, STARTUP_ENV, capture as provenance, verify_evidence_root
from run_gate import PYTHON, ROOT, save, timestamp
from supervision import Pidfd, adopted_children, become_subreaper, capture, process_identity, send_owned
from verify_manifest import seal, sha256, verify
from verify_outcome import verify_outcome


PROTECTED = frozenset({".git", ".agents", ".codex", ".aws"})
LIMIT = 30 * 1024**2
TRANSIENT = 500 * 1024**2
HEADROOM = 3 * 1024**3
CLEANUP = 15
MARGIN = 4 * 1024**2
HISTORICAL_DIRECTORIES = 63
STARTING_R2_DIRECTORIES = 8
VALIDATION_DIRECTORIES = 15
ABSENT_RETAINED_STATES = (
    Path("/tmp/citymind-r2-owner.OaPvzIua"), Path("/tmp/citymind-r2-owner.KfVxqZTB"),
    Path("/tmp/citymind-r2-capability.y1_m0szn"),
)
RETAINED_STATES = ()
HISTORICAL_RETAINED_DIRECTORY_BYTES = 16_384 + 4_096
HISTORICAL_RETAINED_FILE_BYTES = 0
DEFAULT_ACL = "system.posix_acl_default"
# Linux POSIX ACL v2 with only the observed owner, owning group and other entries.
RETAINED_DEFAULT_ACL = bytes.fromhex("0200000001000700ffffffff04000500ffffffff20000600ffffffff")
R2_DIRECTORY_LIMIT = STARTING_R2_DIRECTORIES + VALIDATION_DIRECTORIES
ADJUSTED_DIRECTORY_LIMIT = HISTORICAL_DIRECTORIES + R2_DIRECTORY_LIMIT
STAGES = (
    ("fixture", "fixture", 180, None), ("isolation", "isolation", 300, None),
    ("benchmark", "benchmark", 300, None), ("network", "network", 180, None),
    ("I1", "isolation", 180, (signal.SIGTERM, "runner", 143, "INTERRUPTED")),
    ("I2", "isolation", 180, (signal.SIGINT, "runner", 130, "INTERRUPTED")),
    ("I3", "isolation", 180, (signal.SIGTERM, "driver", None, "INTERRUPTED")),
    ("I4", "isolation", 180, (signal.SIGKILL, "runner", -9, "INCOMPLETE")),
)


def protection_mounts():
    mounts = {}
    for name in sorted(PROTECTED):
        path = EVIDENCE_ROOT / name
        if not path.exists() and not path.is_symlink():
            continue
        command = ["/usr/bin/findmnt", "-M", str(path), "-n", "-o", "ID,TARGET,OPTIONS"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=2, check=False)
        fields = result.stdout.split()
        if result.returncode or len(fields) != 3 or fields[1] != str(path) or "ro" not in fields[2].split(","):
            raise ValueError(f"unverified protection mount: {name}")
        mounts[name] = fields
    return mounts


def directory_names():
    return {path.name for path in EVIDENCE_ROOT.iterdir()
            if path.is_dir() and not path.is_symlink()}


def verify_starting_inventory(historical, mounts, existing):
    if (directory_names() != historical | mounts.keys() | existing
            or historical & existing or mounts.keys() & (historical | existing)
            or len(historical) != HISTORICAL_DIRECTORIES or len(existing) != STARTING_R2_DIRECTORIES):
        raise ValueError("unexpected initial evidence inventory")


def logical_bytes(root):
    total = 0
    for directory, _, filenames in os.walk(root, followlinks=False):
        for name in filenames:
            try:
                info = (Path(directory) / name).lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
    return total


def retained_state_bytes():
    for root in ABSENT_RETAINED_STATES:
        try:
            root.lstat()
        except OSError as error:
            if error.errno != errno.ENOENT:
                raise
        else:
            raise ValueError(f"absent retained state reappeared: {root}")
    total = 0
    for root in RETAINED_STATES:
        info = root.lstat()
        if (root.resolve() != root or not stat.S_ISDIR(info.st_mode)
                or stat.S_IMODE(info.st_mode) != 0o700 or (info.st_uid, info.st_gid) != (1000, 1000)
                or any(root.iterdir())):
            raise ValueError(f"unsafe retained state: {root}")
        attrs = set(os.listxattr(root, follow_symlinks=False))
        if attrs - {DEFAULT_ACL} or (DEFAULT_ACL in attrs and
                os.getxattr(root, DEFAULT_ACL, follow_symlinks=False) != RETAINED_DEFAULT_ACL):
            raise ValueError(f"unsafe retained state ACL or xattrs: {root}")
        total += info.st_size
    return total


def budget(historical, mounts, state, *, headroom=0):
    all_dirs = directory_names()
    if not historical | mounts.keys() <= all_dirs:
        raise ValueError("evidence inventory lost an original entry")
    new = all_dirs - historical - mounts.keys()
    if len(new) > R2_DIRECTORY_LIMIT or len(all_dirs) > ADJUSTED_DIRECTORY_LIMIT + len(mounts) or any(
        not name.startswith(("p04b3-i1-r1-implementation-", "p04b3-i1-r2-")) for name in new
    ):
        raise ValueError("evidence inventory or directory budget exceeded")
    size = sum(logical_bytes(EVIDENCE_ROOT / name) for name in new)
    retained = retained_state_bytes()
    temporary = logical_bytes(state) + retained
    if size >= LIMIT - headroom or temporary >= TRANSIENT - headroom:
        raise ValueError("evidence or transient limit reached")
    if min(shutil.disk_usage(path).free for path in (EVIDENCE_ROOT, state)) < HEADROOM + headroom:
        raise ValueError("disk reserve exhausted")
    return {"raw": len(all_dirs), "adjusted": len(all_dirs) - len(mounts),
            "new": len(new), "bytes": size, "transient_bytes": temporary,
            "retained_startup_state_bytes": retained,
            "historical_retained_directory_bytes": HISTORICAL_RETAINED_DIRECTORY_BYTES,
            "historical_retained_file_bytes": HISTORICAL_RETAINED_FILE_BYTES}


def json_record(directory, name, data):
    save(directory / f"{name}.json", json.dumps(data, sort_keys=True) + "\n")


def frozen_manifest(directory, expected_sha):
    manifest = directory / "candidate-final.sha256"
    if sha256(manifest) != expected_sha:
        raise ValueError("candidate manifest digest mismatch")
    identities = {}
    for row in manifest.read_text().splitlines():
        digest, name = row.split("  ", 1)
        path = ROOT / name
        if (name in identities or not path.is_relative_to(ROOT) or path.resolve() != path
                or sha256(path) != digest):
            raise ValueError(f"candidate identity mismatch: {name}")
        identities[name] = digest
    return identities


def verify_historical(directory, check=lambda: None):
    index = json.loads((directory / "historical-manifests.json").read_text())
    for name, digest in index.items():
        check()
        path = EVIDENCE_ROOT / name
        if sha256(path / "SHA256SUMS") != digest:
            raise ValueError(f"historical manifest changed: {name}")
        verify(path)
    unsealed = json.loads((directory / "unsealed-identities.json").read_text())
    for name, expected in unsealed.items():
        check()
        path = EVIDENCE_ROOT / name
        if set(expected) != {file.name for file in path.iterdir()}:
            raise ValueError(f"unsealed inventory changed: {name}")
        for filename, pinned in expected.items():
            file = path / filename
            info = file.lstat()
            current = [sha256(file), info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
                       info.st_ino, info.st_mtime_ns, info.st_size]
            if pinned != current:
                raise ValueError(f"unsealed artifact changed: {filename}")


def children(pid):
    try:
        children_file = Path(f"/proc/{pid}/task/{pid}/children")
        return [int(value) for value in children_file.read_text().split()]
    except FileNotFoundError:
        return []


def cmdline(pid):
    try:
        return (Path("/proc") / str(pid) / "cmdline").read_bytes().split(b"\0")
    except FileNotFoundError:
        return []


def lifecycle(signal_name, target):
    started = time.monotonic()
    record = {"signal": signal_name.name, "target": target, "result": "NOT_EXERCISED",
              "payload_exit": "UNKNOWN"}

    def observe(driver, driver_id):
        if record["result"] != "NOT_EXERCISED":
            return
        if time.monotonic() - started > 60:
            raise ValueError("lifecycle signal window missed")
        if not driver_id or driver_id[:3] != (os.getpid(), driver, driver) or process_identity(driver) != driver_id:
            return
        for runner in children(driver):
            runner_id = process_identity(runner)
            if (not runner_id or runner_id[:3] != (driver, runner, runner)
                    or runner_id[3] < driver_id[3] or not any(
                        arg.endswith(b"/run_gate.py") for arg in cmdline(runner))):
                continue
            for payload in children(runner):
                payload_id = process_identity(payload)
                if (b"pytest" not in cmdline(payload) or not payload_id
                        or payload_id[:3] != (runner, runner, runner)
                        or payload_id[3] < runner_id[3]):
                    continue
                pid, identity = (driver, driver_id) if target == "driver" else (runner, runner_id)
                if (process_identity(driver) == driver_id and process_identity(runner) == runner_id
                        and process_identity(payload) == payload_id and send_owned(pid, identity, signal_name)):
                    record.update(result="SIGNALLED", pid=pid, parent=identity[0],
                                  group=identity[1], session=identity[2], start_time=identity[3],
                                  payload_pid=payload)
                return

    return observe, record


def paths_from_output(output):
    values = {}
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in {"BUNDLE", "RECEIPT"}:
            path = Path(value)
            if key in values or path.parent != EVIDENCE_ROOT or path.resolve() != path:
                raise ValueError("invalid or duplicate evidence path")
            values[key] = path
    return values


def recorded_outcome(paths, policy, digest):
    receipt = paths.get("RECEIPT")
    bundle = paths.get("BUNDLE")
    observed = "UNKNOWN"
    if receipt is not None:
        exit_record = receipt / "runner.exit.json"
        if exit_record.is_file():
            try:
                record = fields(parse(exit_record.read_bytes()), {"observed_exit": int, "ended": str})
                instant(record["ended"])
                observed = record["observed_exit"]
            except (ValueError, OSError):
                # A partially written exit record cannot attest an actual exit.
                pass
        if bundle is None:
            runner_stdout = receipt / "runner.stdout"
            if runner_stdout.is_file():
                names = [line.partition("=")[2] for line in runner_stdout.read_text(errors="replace").splitlines()
                         if line.startswith("EVIDENCE_DIRECTORY=")]
                if len(names) == 1:
                    candidate = Path(names[0])
                    if candidate.parent == EVIDENCE_ROOT and candidate.resolve() == candidate:
                        bundle = candidate
    if (receipt is None or bundle is None or not (receipt / "SHA256SUMS").is_file()
            or not (bundle / "SHA256SUMS").is_file()):
        return "INCOMPLETE", observed, receipt, bundle, None
    try:
        outcome = verify_outcome(bundle, receipt, policy, digest)
    except (OSError, ValueError, KeyError, TypeError) as error:
        return "REJECTED", observed, receipt, bundle, str(error)
    return outcome, observed, receipt, bundle, None


class EnclosingInterrupt(ValueError):
    def __init__(self, signum):
        super().__init__("enclosing validation interrupted")
        self.signum = signum


class RunBoundary:
    def __init__(self, state, deadline):
        self.state = state
        self.deadline = deadline
        self.signal = None

    def interrupt(self, signum, _frame):
        self.signal = self.signal or signum

    def check(self, reserve=0):
        if self.signal is not None:
            raise EnclosingInterrupt(self.signal)
        stop = self.state / "stop-requested"
        if stop.exists():
            signum = signal.SIGINT if stop.read_text().strip() == "2" else signal.SIGTERM
            raise EnclosingInterrupt(signum)
        if time.monotonic() + reserve >= self.deadline:
            raise ValueError("aggregate deadline expired")
def execute(args, terminal, mounts, historical, policy, boundary):
    for name, profile, ceiling, case in STAGES:
        boundary.check(CLEANUP)
        started = time.monotonic()
        before = budget(historical, mounts, args.state, headroom=MARGIN)
        needed = 0 if name == "network" else 2
        if protection_mounts() != mounts or before["new"] + needed > R2_DIRECTORY_LIMIT:
            raise ValueError("mount or directory budget changed")
        remaining = min(ceiling, boundary.deadline - started)
        if remaining <= CLEANUP:
            raise ValueError("deadline leaves insufficient cleanup time")
        observe, lifecycle_record = lifecycle(*case[:2]) if case else (None, None)
        next_sample = started

        def monitor(pid, identity):
            nonlocal next_sample
            boundary.check()
            now = time.monotonic()
            if now >= next_sample:
                budget(historical, mounts, args.state, headroom=MARGIN)
                next_sample = now + 0.1
            if observe:
                observe(pid, identity)

        dirs_before = directory_names()
        owned_before = set(args.state.iterdir())
        cache = tempfile.mkdtemp(prefix="citymind-r2-cache.", dir=args.state)
        argv = [str(PYTHON), "-EB", "-X", f"pycache_prefix={cache}",
                str(ROOT / "scripts/evidence/validate_r1.py"), profile, "--context", "owner",
                "--policy", str(args.policy), "--policy-sha256", args.policy_sha256]
        if name == "network":
            argv.extend(("--network-receipt", str(terminal)))
        json_record(terminal, f"{name}.dispatch", {
            "argv": argv, "cwd": str(ROOT), "environment": STARTUP_ENV,
            "started": timestamp(), "budget_before": before,
        })
        try:
            with (terminal / f"{name}.stdout").open("xb") as stdout, (
                terminal / f"{name}.stderr").open("xb") as stderr:
                driver_exit = capture(
                    argv, cwd=ROOT, env=STARTUP_ENV, stdout=stdout, stderr=stderr,
                    ceiling=max(0.01, remaining - CLEANUP - (time.monotonic() - started)),
                    observe=monitor, install_handlers=False,
                )
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            json_record(terminal, f"{name}.aborted", {
                "reason": str(error), "observed_driver_exit": getattr(error, "observed_exit", "UNKNOWN"),
                "lifecycle": lifecycle_record,
            })
            raise
        leftovers = set(args.state.iterdir()) - owned_before - {args.state / "stop-requested"}
        cleanup = []
        # The enclosing Bash owns the entire state root and cleans it on exit.
        # Removing per-stage leftovers here requires that the supervisor returned with no children.
        if list(adopted_children()):
            raise ValueError("owned process remained after capture")
        for path in sorted(leftovers):
            if (path.parent != args.state or path.resolve() != path or not path.is_dir()
                    or not path.name.startswith(("citymind-i1-state.", "citymind-r1-net-", "citymind-r2-cache."))):
                raise ValueError("unexpected disposable state")
            shutil.rmtree(path)
            cleanup.append(path.name)
        paths = paths_from_output((terminal / f"{name}.stdout").read_text())
        outcome = "NETWORK" if name == "network" else "INCOMPLETE"
        runner_exit = "UNKNOWN"
        rejection = None
        known_dirs = set()
        if name != "network":
            outcome, runner_exit, receipt, bundle, rejection = recorded_outcome(
                paths, args.policy, args.policy_sha256)
            known_dirs = {path.name for path in (receipt, bundle) if path is not None and path.is_dir()}
        inventory_ok = directory_names() == dirs_before | known_dirs
        if name == "network":
            inventory_ok = inventory_ok and paths == {"RECEIPT": terminal}
        elapsed = time.monotonic() - started
        json_record(terminal, f"{name}.observed", {
            "driver_exit": driver_exit, "runner_exit": runner_exit, "classification": outcome,
            "semantic_rejection": rejection, "inventory_matches": inventory_ok,
            "ended": timestamp(), "elapsed_seconds": elapsed, "lifecycle": lifecycle_record,
            "owned_survivors": [], "owned_state_removed": cleanup,
            "remaining_owned_state": sorted(p.name for p in set(args.state.iterdir()) - owned_before),
            "budget_after": budget(historical, mounts, args.state),
        })
        boundary.check()
        if not inventory_ok:
            raise ValueError("unexpected workload directory inventory")
        if elapsed >= ceiling:
            raise ValueError("workload or aggregate deadline expired")
        if case:
            if (driver_exit == 0 or (case[2] is not None and runner_exit != case[2]) or outcome != case[3]
                    or lifecycle_record["result"] != "SIGNALLED"):
                raise ValueError(f"required lifecycle result missing: {name}")
        elif driver_exit or outcome != {"fixture": "EXPECTED_FIXTURE_FAILURE", "network": "NETWORK"}.get(name, "PASS"):
            raise ValueError(f"required profile failed: {name}")
    for profile, expected in policy["identity"].items():
        boundary.check(CLEANUP)
        if provenance(ROOT, profile) != expected:
            raise ValueError("post-validation candidate or runtime identity changed")
    frozen_manifest(args.implementation, args.candidate_sha256)
    verify_historical(args.implementation, boundary.check)
    boundary.check(CLEANUP)
    if protection_mounts() != mounts:
        raise ValueError("post-validation managed mounts changed")
    json_record(terminal, "final-integrity", budget(historical, mounts, args.state))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("implementation", type=Path)
    parser.add_argument("policy", type=Path)
    parser.add_argument("policy_sha256")
    parser.add_argument("--parent-net", required=True)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--deadline", required=True, type=float)
    args = parser.parse_args()
    os.umask(0o077)
    boundary = RunBoundary(args.state, args.deadline)
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, boundary.interrupt)
    boundary.check(CLEANUP)
    if dict(os.environ) != STARTUP_ENV or not sys.flags.ignore_environment or not sys.dont_write_bytecode:
        parser.exit(1, "sanitized startup required\n")
    if (args.state.parent != Path("/tmp") or not args.state.name.startswith("citymind-r2-owner.")
            or args.state.resolve() != args.state or args.state.stat().st_mode & 0o777 != 0o700
            or sys.pycache_prefix != str(args.state / "startup")):
        parser.exit(1, "invalid private startup state\n")
    if not re.fullmatch(r"net:\[\d+\]", args.parent_net) or os.readlink("/proc/self/ns/net") == args.parent_net:
        parser.exit(1, "enclosing disposable network namespace not established\n")
    verify_evidence_root(EVIDENCE_ROOT)
    verify(args.implementation)
    frozen_manifest(args.implementation, args.candidate_sha256)
    policy = load_policy(args.policy, args.policy_sha256, EVIDENCE_ROOT / "incoming", EVIDENCE_ROOT / "receipt")
    if policy["repo"] != str(ROOT):
        raise ValueError("policy repository differs from validation repository")
    for profile, expected in policy["identity"].items():
        if provenance(ROOT, profile) != expected:
            raise ValueError("initial candidate or runtime identity changed")
    verify_historical(args.implementation, boundary.check)
    boundary.check(CLEANUP)
    historical = set(json.loads((args.implementation / "historical-directories.json").read_text()))
    mounts = protection_mounts()
    existing = set(json.loads((args.implementation / "starting-r2-directories.json").read_text()))
    verify_starting_inventory(historical, mounts, existing)
    become_subreaper()
    os.close(Pidfd().open(os.getpid()))
    if list(adopted_children()):
        parser.exit(1, "validation supervisor must start without children\n")
    # Cap each file and monitor aggregate use with headroom before the assignment ceilings.
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2, 8 * 1024**2))
    initial = budget(historical, mounts, args.state, headroom=MARGIN)
    terminal = Path(tempfile.mkdtemp(prefix="p04b3-i1-r2-owner-network-receipt.", dir=EVIDENCE_ROOT))
    print(f"OWNER_VALIDATION_RECEIPT={terminal}", flush=True)
    json_record(terminal, "initial-integrity", {"budget": initial, "protected_mounts": mounts})
    status = 1
    try:
        helper = ["/bin/bash", str(ROOT / "scripts/evidence/network_preflight.sh"), "offline",
                  str(PYTHON), args.parent_net, str(terminal / "enclosing.network")]
        with (terminal / "enclosing-preflight.stdout").open("xb") as stdout, (
                terminal / "enclosing-preflight.stderr").open("xb") as stderr:
            result = capture(helper, cwd=ROOT, env={**STARTUP_ENV, "TMPDIR": str(args.state)},
                             stdout=stdout, stderr=stderr, ceiling=10,
                             observe=lambda *_: boundary.check(), install_handlers=False)
        json_record(terminal, "enclosing-preflight", {"argv": helper, "observed_exit": result})
        if result or "preflight=PASS" not in (terminal / "enclosing.network").read_text().splitlines():
            raise ValueError("enclosing offline preflight failed")
        execute(args, terminal, mounts, historical, policy, boundary)
        boundary.check(CLEANUP)
        status = 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        json_record(terminal, "failure", {"reason": str(error), "ended": timestamp()})
        print(f"validation stopped: {error}", file=sys.stderr)
    finally:
        json_record(terminal, "terminal-result", {"intended_exit": status, "ended": timestamp()})
        seal(terminal)
    if list(adopted_children()):
        raise RuntimeError("owned children remain; disposable state retained")
    final_budget = None
    try:
        boundary.check()
        if protection_mounts() != mounts:
            raise ValueError("managed mounts changed during terminal sealing")
        final_budget = budget(historical, mounts, args.state, headroom=MARGIN)
        if status == 0 and final_budget["new"] != R2_DIRECTORY_LIMIT:
            raise ValueError("final inventory does not account for all validation directories")
        boundary.check()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(error, file=sys.stderr)
        status = 1
    # Account for the sealed receipt before authorizing cleanup. The remaining
    # margin covers this small marker and the separate exit report.
    save(args.state / "cleanup-authorized", f"{terminal}\n{json.dumps(final_budget, sort_keys=True)}\n")
    try:
        boundary.check()
    except ValueError as error:
        print(error, file=sys.stderr)
        status = 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
