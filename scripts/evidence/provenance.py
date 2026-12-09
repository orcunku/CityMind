"""Approved repository and runtime identities for I1-R2."""

import os
from pathlib import Path
import stat
import subprocess
import sys

from verify_manifest import sha256

EVIDENCE_ROOT = Path("/workspaces/citymind-reports/evidence")
BASELINE = EVIDENCE_ROOT / "p04b2-i4-recovery.IVQQjWUD/source-test.sha256"
BASELINE_DIGEST = "986ff4d11c0fb0595dab74267f373a99649f44c774769d587e529be44cdd8ab2"
HISTORICAL = EVIDENCE_ROOT / "package03-historical-benchmark.json"
BENCHMARK = "ccb04ce6a3eb7f61c38cd66a69c3c0b5bc45837ee0c69ed9e37019f810b17380"
DATASET = "ad5d0f97be32125c68316f0deee7ac4facb66f069be96713f4d6baeb6465449b"
STARTUP_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
PINNED_HEAD = "e10425811ec15ab9868f050a25a041e7049382b7"
PINNED_BRANCH = "wip/package-04-reliability"


def verify_evidence_root(root):
    if root.resolve(strict=True) != root.absolute():
        raise ValueError("evidence root contains a symbolic link")
    for path in (root.parent, root):
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
                or (info.st_uid, info.st_gid) != (os.getuid(), os.getgid())):
            raise ValueError(f"unsafe evidence directory ownership or mode: {path}")
    if {"system.posix_acl_default", "system.posix_acl_access"} & set(os.listxattr(root)):
        raise ValueError("unsafe evidence root ACL")


def capture(root, profile):
    def git(*args):
        return subprocess.check_output(
            ["/usr/bin/git", "--no-optional-locks", *args], cwd=root, env=STARTUP_ENV,
        )

    head = git("rev-parse", "HEAD").decode().strip()
    branch = git("branch", "--show-current").decode().strip()
    staged = git("diff", "--cached", "--name-only", "-z")
    if (head, branch) != (PINNED_HEAD, PINNED_BRANCH) or staged:
        raise ValueError("unexpected repository checkpoint or staged changes")
    if sha256(BASELINE) != BASELINE_DIGEST:
        raise ValueError("baseline manifest changed")
    baseline = dict(line.split("  ", 1)[::-1] for line in BASELINE.read_text().splitlines())
    tracked = git("ls-files", "-z").decode().strip("\0").split("\0")
    if len(baseline) != 415 or set(baseline) | {"tests/evidence/test_evidence.py"} != {
        p for p in tracked if p.startswith(("src/", "tests/"))
    }:
        raise ValueError("baseline inventory mismatch")
    candidates = {
        ".gitignore", "docs/EVIDENCE_ENGINEERING_RUNBOOK.md",
        "docs/AGENT_ENGINEERING_PROTOCOL.md", "docs/PACKAGE_04_OPEN_FINDINGS_REGISTER.md",
    }
    for folder in ("scripts/evidence", "tests/evidence"):
        candidates.update(str(p.relative_to(root)) for p in (root / folder).iterdir() if p.is_file())
    status = git("status", "--porcelain=v1", "--untracked-files=all", "-z").decode()
    for entry in status.strip("\0").split("\0") if status else ():
        if entry[:3] not in (" M ", "?? ") or entry[3:] not in candidates:
            raise ValueError("unexpected worktree change")
    for name, expected in baseline.items():
        path = root / name
        if path.resolve(strict=True) != path or sha256(path) != expected:
            raise ValueError(f"baseline changed: {name}")
    executable = Path(sys.executable).resolve(strict=True)
    identity = {
        "head": head, "branch": branch, "status": status.split("\0")[:-1],
        "head_tree": git("rev-parse", "HEAD^{tree}").decode().strip(),
        "index_diff_empty": True,
        "baseline": {"path": str(BASELINE), "sha256": BASELINE_DIGEST, "verified_paths": 415},
        "candidates": {name: sha256(root / name) for name in sorted(candidates)},
        "interpreter": {"path": sys.executable, "realpath": str(executable),
                        "version": sys.version, "sha256": sha256(executable)},
        "executables": {p: sha256(Path(p)) for p in
                        ("/usr/bin/unshare", "/bin/bash", "/usr/sbin/ip", "/usr/bin/readlink")},
    }
    if profile == "benchmark":
        dataset = root / "evaluation/datasets/package03_v1.json"
        identity["benchmark_inputs"] = {str(dataset): sha256(dataset), str(HISTORICAL): sha256(HISTORICAL)}
        if identity["benchmark_inputs"] != {str(dataset): DATASET, str(HISTORICAL): BENCHMARK}:
            raise ValueError("benchmark inputs differ from approved identities")
    return identity
