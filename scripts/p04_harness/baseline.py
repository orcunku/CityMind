"""Read-only integrity and dependency inventory for the C2 release."""

import hashlib
import json
import os
from pathlib import Path
import stat
import time
import types

FROZEN_REPO = Path("/workspaces/CityMind")
SUCCESSOR = Path("/home/codespace/citymind-p04-successor")
VENV = FROZEN_REPO / ".venv-multiprovider"
BASE = Path("/home/codespace/.local/share/uv/python/cpython-3.12.3-linux-x86_64-gnu")
PYTHON = VENV / "bin/python"
EVIDENCE = Path("/workspaces/citymind-reports/evidence")
AUDIT = FROZEN_REPO / "data/audit/audit.jsonl"
PREPARATION = Path("/home/codespace/citymind-hermetic-harness-prep-01/integrity.py")
PREPARATION_SHA = "249cbefe53b06c39bfaa764f89cf3a441cbdb94d3fab1fc90109a155d660f715"
FIXTURE_SHA = "6fb3e9d6f792a9df5c1a045a535b2e236dfe471c24d2c37bdb16c641b9b054dc"
NATIVE = tuple(Path(name) for name in (
    "/usr/bin/python3", "/usr/bin/python3.12", "/usr/bin/unshare", "/usr/bin/git", "/usr/bin/bash",
    "/usr/bin/readlink", "/usr/bin/mktemp", "/usr/bin/rmdir", "/usr/bin/touch",
    "/usr/sbin/ip", "/usr/bin/ip", "/etc/ld.so.cache", "/etc/python3.12/sitecustomize.py",
))
READONLY_SOURCES = tuple(map(str, (
    SUCCESSOR / "src", SUCCESSOR / "tests", SUCCESSOR / "scripts",
    AUDIT, VENV, BASE, Path("/usr"), Path("/etc/ld.so.cache"),
)))
NOFOLLOW = os.O_NOFOLLOW | os.O_CLOEXEC


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, limit):
    parent = os.open("/", os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for component in path.parent.parts[1:]:
            child = os.open(component, os.O_DIRECTORY | NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        with os.fdopen(os.open(path.name, os.O_RDONLY | NOFOLLOW | os.O_NONBLOCK, dir_fd=parent), "rb") as stream:
            start = os.fstat(stream.fileno())
            require(stat.S_ISREG(start.st_mode) and start.st_nlink == 1 and start.st_size <= limit,
                    f"unsafe bounded input: {path}")
            content = stream.read(limit + 1)
            finish = os.fstat(stream.fileno())
            entry = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            require(len(content) == start.st_size and identity(start) == identity(finish) == identity(entry),
                    f"input drift: {path}")
            return content, finish, sorted(os.listxattr(stream.fileno()))
    finally:
        os.close(parent)


def identity(st):
    return [st.st_mode, st.st_uid, st.st_gid, st.st_size, st.st_dev,
            st.st_ino, st.st_nlink, st.st_mtime_ns, st.st_ctime_ns]


def audit():
    raw, info, attributes = read(AUDIT, 1001928)
    return {"path": str(AUDIT), "identity": identity(info),
            "xattrs": attributes, "sha256": digest(raw)}


def checked_module(path, sha, name):
    payload, _, _ = read(path, 1024**2)
    require(digest(payload) == sha, f"module digest mismatch: {path}")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(payload, path, "exec"), module.__dict__)
    return module


def historical(deadline, prep, tracked, parent_acl):
    parent = EVIDENCE.parent
    actual = {name: os.getxattr(parent, name).hex() for name in os.listxattr(parent)}
    require(actual == parent_acl and set(actual) <= {"system.posix_acl_default"},
            "historical parent ACL differs from the Owner disposition")
    if actual:
        # The previous verifier rejects any ACL. Retain all its payload checks
        # and permit only the separately pinned default ACL at this exact parent.
        class ParentACL:
            def __getattr__(self, name):
                return getattr(os, name)

            def listxattr(self, path):
                names = os.listxattr(path)
                if path == parent:
                    row = {name: os.getxattr(path, name).hex() for name in names}
                    require(row == parent_acl, "historical parent ACL drift")
                    return []
                return names

        prep.os = ParentACL()
    return prep.evidence(deadline, tracked)


def checkout(deadline, prep):
    git = lambda *args: prep.git(deadline, *args)
    branch = git("symbolic-ref", "--short", "HEAD").decode().strip()
    head, tree = git("rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
    index = prep.digest(FROZEN_REPO / ".git/index")
    require(not git("diff", "--cached", "--name-only", "-z")
            and not git("diff", "--no-ext-diff", "--no-textconv", "--check"), "index or whitespace drift")
    status = prep.null_rows(git("status", "--porcelain=v1", "--untracked-files=all", "-z"))
    tracked = {}
    for row in prep.null_rows(git("ls-files", "--stage", "-z")):
        fields, name = row.split("\t", 1)
        mode, _, stage = fields.split()
        require(stage == "0" and prep.safe_relative(name) and name not in tracked, "invalid index entry")
        tracked[name] = {"filesystem": prep.file_snapshot(FROZEN_REPO / name, mode)}
    caches = prep.null_rows(git("ls-files", "--others", "--ignored", "--exclude-standard",
                                 "-z", "--", "src", "tests", "scripts", "docs"))
    require(prep.digest(FROZEN_REPO / ".git/index") == index, "index drift during snapshot")
    return tracked, {
        "branch": branch, "head": head, "tree": tree, "index": index,
        "tracked_count": len(tracked),
        "tracked_sha256": digest(canonical({path: item["filesystem"] for path, item in tracked.items()})),
        "status": sorted(status),
        "ignored_sha256": digest(canonical({name: prep.file_snapshot(FROZEN_REPO / name, None) for name in caches})),
    }


def dependency_manifest(deadline):
    """Bounded file identity of the installed interpreter and its import closure.

    The venv (including metadata, native extensions, startup, bytecode and
    symlinks), base interpreter and system native library tree are inventoried.
    This is a local executable baseline, not a publisher authenticity claim.
    """
    roots = (VENV, BASE, Path("/usr/lib/x86_64-linux-gnu"), Path("/usr/lib/python3.12"))
    manifest = {}
    total = 0

    def record(path):
        nonlocal total
        require(len(manifest) < 80000 and time.monotonic() < deadline, "dependency inventory limit")
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode):
            target = path.resolve(strict=True)
            inside = any(target.is_relative_to(root) for root in roots)
            require(inside or target in NATIVE or (target.is_relative_to("/usr/lib") and target.is_file()),
                    f"unapproved dependency link: {path}")
            manifest[str(path)] = [st.st_mode, os.readlink(path)]
            if not inside and str(target) not in manifest:
                record(target)
        elif stat.S_ISREG(st.st_mode):
            total += st.st_size
            require(total <= 4 * 1024**3, "dependency content limit")
            with path.open("rb") as stream:
                opened = os.fstat(stream.fileno())
                require(identity(st) == identity(opened), f"dependency replaced: {path}")
                sha = hashlib.file_digest(stream, "sha256").hexdigest()
                require(identity(st) == identity(path.lstat()) == identity(os.fstat(stream.fileno())),
                        f"dependency drift: {path}")
            manifest[str(path)] = [st.st_mode, st.st_size, sha]
        elif stat.S_ISDIR(st.st_mode):
            manifest[str(path)] = [st.st_mode]
        else:
            raise ValueError(f"unapproved dependency entry: {path}")

    for root in roots:
        require(root.resolve(strict=True) == root, f"unexpected dependency root: {root}")
        record(root)
        for directory, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
            for name in sorted(dirs + files):
                record(Path(directory) / name)
    for path in NATIVE:
        if str(path) not in manifest:
            record(path)
    require(manifest[str(PYTHON.resolve())][2] ==
            "4933b6c4a8521fb3aa93856701e30b3ac2626d3c47ceb22965a3b0b422e85b44",
            "approved Python bytes changed")
    return manifest


def walk_error(error):
    raise error
