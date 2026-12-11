"""Read-only, versioned C2 execution inventory. This CLI imports no harness code."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time

SCHEMA = 2
MIB = 1024**2
FROZEN_REPO = Path("/workspaces/CityMind")
SUCCESSOR = Path("/home/codespace/citymind-p04-successor")
VENV = FROZEN_REPO / ".venv-multiprovider"
PREPARATION = Path("/home/codespace/citymind-hermetic-harness-prep-01/integrity.py")
NETWORK = SUCCESSOR / "scripts/evidence/network_preflight.sh"
SYSTEM_PYTHON = Path("/usr/bin/python3")
WORKLOAD_PYTHON = VENV / "bin/python"
AUDIT = FROZEN_REPO / "data/audit/audit.jsonl"
MOUNT_SOURCES = (SUCCESSOR / "src", SUCCESSOR / "tests", SUCCESSOR / "scripts",
                 AUDIT, VENV, Path("/home/codespace/.local/share/uv/python/cpython-3.12.3-linux-x86_64-gnu"),
                 Path("/usr"), Path("/etc/ld.so.cache"))
BOOT_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
PROGRAMS = (
    SYSTEM_PYTHON, WORKLOAD_PYTHON, Path("/usr/bin/unshare"), Path("/bin/bash"),
    Path("/usr/sbin/ip"), Path("/usr/bin/readlink"), Path("/usr/bin/mktemp"),
    Path("/usr/bin/rmdir"), Path("/usr/bin/git"), Path("/usr/bin/findmnt"), Path("/usr/bin/touch"),
    Path("/usr/bin/env"), Path("/usr/bin/timeout"), Path("/usr/bin/prlimit"), Path("/usr/bin/sha256sum"),
)
MULTIARCH = Path("/usr/lib/x86_64-linux-gnu")
LOADER_CACHE = Path("/etc/ld.so.cache")
NOFOLLOW = os.O_NOFOLLOW | os.O_CLOEXEC


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encode(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


def stable(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def clean(path):
    require(path.is_absolute() and ".." not in path.parts and path != Path("/"), f"unsafe path {path}")
    return path


def directory_fd(path):
    """Walk canonical components with no-follow opens."""
    fd = os.open("/", os.O_DIRECTORY | NOFOLLOW)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_DIRECTORY | NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_config(path, limit=MIB):
    parent = directory_fd(clean(path).parent)
    try:
        with os.fdopen(os.open(path.name, os.O_RDONLY | NOFOLLOW | os.O_NONBLOCK, dir_fd=parent), "rb") as file:
            first = os.fstat(file.fileno())
            require(stat.S_ISREG(first.st_mode) and first.st_size <= limit, f"unsafe config {path}")
            data = file.read(limit + 1)
            final = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            require(len(data) == first.st_size and stable(first) == stable(final) == stable(os.fstat(file.fileno())),
                    f"config drift {path}")
            return data
    finally:
        os.close(parent)


def absence(path):
    parent = directory_fd(clean(path).parent)
    try:
        try:
            os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise ValueError(f"required absent: {path}")
    finally:
        os.close(parent)


def cache_paths(data):
    require(data[:20] == b"glibc-ld.so.cache1.1", "unsupported glibc cache")
    count, strings = struct.unpack_from("<II", data, 20)
    end = 48 + count * 24
    require(end <= len(data) and end + strings <= len(data), "malformed glibc cache")

    def string(index):
        require(end <= index < end + strings, "invalid glibc cache string")
        stop = data.find(b"\0", index, end + strings)
        require(stop >= 0, "unterminated glibc cache string")
        return os.fsdecode(data[index:stop])

    entries = {}
    for offset in range(48, end, 24):
        flags, name, path, _, _ = struct.unpack_from("<iIIIQ", data, offset)
        if flags == 0x303:  # ELF libc6, x86-64 ABI
            entries.setdefault(string(name), set()).add(clean(Path(string(path))))
    require(entries, "empty x86-64 loader cache")
    return entries


def elf(file, size):
    """Read ELF headers and dynamic tags without loading the object."""
    header = file.read(64)
    if not header.startswith(b"\x7fELF"):
        return None
    if header[4:6] == b"\x01\x01":
        # Multiarch directories can contain unused i386 objects.
        require(len(header) == 64 and struct.unpack_from("<H", header, 18)[0] == 3,
                "unsupported 32-bit ELF machine")
        return None
    require(len(header) == 64 and header[4:6] == b"\x02\x01"
            and struct.unpack_from("<H", header, 18)[0] == 62, "unsupported ELF ABI")

    def read_at(offset, length, limit=MIB):
        require(0 <= length <= limit and 0 <= offset <= size - length, "invalid ELF range")
        file.seek(offset)
        data = file.read(length)
        require(len(data) == length, "short ELF read")
        return data

    offset = struct.unpack_from("<Q", header, 32)[0]
    width, count = struct.unpack_from("<HH", header, 54)
    if not count:
        return None  # Relocatable object, never dispatched.
    require(width == 56 and count <= 256, "unsupported ELF program headers")
    loads, dynamic, interpreter = [], None, None
    for kind, _, pos, address, _, length, _, _ in struct.iter_unpack(
            "<IIQQQQQQ", read_at(offset, width * count)):
        if kind == 1:
            loads.append((pos, address, length))
        elif kind == 2:
            require(dynamic is None, "multiple ELF dynamic tables")
            dynamic = read_at(pos, length)
        elif kind == 3:
            require(interpreter is None, "multiple ELF interpreters")
            interpreter = os.fsdecode(read_at(pos, length, 4096).rstrip(b"\0"))
            clean(Path(interpreter))
    tags = {}
    if dynamic is not None:
        for tag, value in struct.iter_unpack("<qQ", dynamic):
            if tag == 0:
                break
            tags.setdefault(tag, []).append(value)
    names = {}
    if any(tag in tags for tag in (1, 15, 29)):
        [address], [length] = tags[5], tags[10]
        [start] = [pos + address - base for pos, base, span in loads if base <= address <= base + span - length]
        table = read_at(start, length, 32 * MIB)
        for tag, label in ((1, "needed"), (15, "rpath"), (29, "runpath")):
            values = []
            for index in tags.get(tag, ()):
                end = table.find(b"\0", index)
                require(0 <= index < end, "invalid ELF dynamic string")
                values.append(os.fsdecode(table[index:end]))
            names[label] = values
    return {"interpreter": interpreter, **names}


class Inventory:
    def __init__(self, deadline, allowed):
        self.deadline = deadline
        self.allowed = tuple(allowed)
        self.rows = {}
        self.objects = {}
        self.tree_roots = set()
        self.total = 0

    def available(self):
        require(time.monotonic() < self.deadline and len(self.rows) < 90000
                and self.total <= 5 * 1024**3, "execution inventory resource limit")

    def row(self, fd, name, path, before, kind):
        info = {"kind": kind, "mode": before.st_mode, "uid": before.st_uid, "gid": before.st_gid}
        if kind == "link":
            info["target"] = os.readlink(name, dir_fd=fd)
            info["mtime_ns"] = before.st_mtime_ns
        elif kind == "directory":
            child = os.open(name, os.O_DIRECTORY | NOFOLLOW, dir_fd=fd)
            try:
                require(stable(os.fstat(child)) == stable(before), f"directory ACL target changed {path}")
                info["acl"] = {
                    key: hashlib.sha256(os.getxattr(child, key)).hexdigest()
                    for key in sorted(os.listxattr(child))
                    if key in {"system.posix_acl_access", "system.posix_acl_default"}
                }
            finally:
                os.close(child)
        elif kind == "file":
            self.total += before.st_size
            self.available()
            flags = os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW
            with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as file:
                require(stable(os.fstat(file.fileno())) == stable(before), f"input replaced {path}")
                info["size"] = before.st_size
                info["mtime_ns"] = before.st_mtime_ns
                info["sha256"] = hashlib.file_digest(file, "sha256").hexdigest()
                file.seek(0)
                try:
                    metadata = elf(file, before.st_size)
                except (ValueError, KeyError, struct.error) as error:
                    raise ValueError(f"unreadable ELF metadata at {path}: {error}") from error
                if metadata is not None:
                    self.objects[str(path)] = metadata
                info["xattrs"] = {
                    key: hashlib.sha256(os.getxattr(file.fileno(), key)).hexdigest()
                    for key in sorted(os.listxattr(file.fileno()))
                    if key in {"system.posix_acl_access", "security.capability"}
                }
                require(stable(os.fstat(file.fileno())) == stable(before), f"input changed {path}")
        require(stable(os.stat(name, dir_fd=fd, follow_symlinks=False)) == stable(before),
                f"directory entry changed {path}")
        old = self.rows.setdefault(str(path), info)
        require(old == info, f"revisited input changed {path}")

    def visit(self, fd, name, path, traverse):
        self.available()
        before = os.stat(name, dir_fd=fd, follow_symlinks=False)
        mode = before.st_mode
        if stat.S_ISDIR(mode):
            with os.scandir(child := os.open(name, os.O_DIRECTORY | NOFOLLOW, dir_fd=fd)) as children:
                try:
                    require(stable(os.fstat(child)) == stable(before), f"directory replaced {path}")
                    self.row(fd, name, path, before, "directory")
                    if traverse:
                        for entry in sorted(children, key=lambda item: item.name):
                            self.visit(child, entry.name, path / entry.name, True)
                    require(stable(os.fstat(child)) == stable(before), f"directory changed {path}")
                finally:
                    os.close(child)
        elif stat.S_ISREG(mode):
            self.row(fd, name, path, before, "file")
        elif stat.S_ISLNK(mode):
            self.row(fd, name, path, before, "link")
        else:
            raise ValueError(f"unexpected inventory type {path}")

    def canonical(self, path, *, traverse=False):
        clean(path)
        if traverse:
            self.tree_roots.add(path)
        parent = directory_fd(path.parent)
        try:
            self.visit(parent, path.name, path, traverse)
        finally:
            os.close(parent)

    def follow(self, path):
        """Record every alias hop, then require its terminal target in scope."""
        requested = clean(path)
        resolved = Path("/")
        pending = list(requested.parts[1:])
        hops = 0
        while pending:
            part = pending.pop(0)
            if part == "..":
                resolved = resolved.parent
                continue
            if part == ".":
                continue
            candidate = resolved / part
            if candidate.is_symlink():
                self.canonical(candidate)
                target = Path(self.rows[str(candidate)]["target"])
                if target.is_absolute():
                    resolved = Path("/")
                    pending = list(target.parts[1:]) + pending
                else:
                    pending = list(target.parts) + pending
                hops += 1
                require(hops <= 40, f"symlink loop {requested}")
            else:
                resolved = candidate
        aliases = {Path("/" + name): Path("/usr/" + name) for name in ("bin", "sbin", "lib", "lib64")}
        require(aliases.get(requested) == resolved
                or any(resolved == anchor or resolved.is_relative_to(anchor) for anchor in self.allowed),
                f"native or import link outside bound roots: {requested} -> {resolved}")
        require(requested.resolve(strict=True) == resolved, f"alias changed {requested}")
        if str(resolved) not in self.rows:
            self.canonical(resolved)
        require(self.rows[str(resolved)]["kind"] != "directory"
                or aliases.get(requested) == resolved
                or any(resolved.is_relative_to(root) for root in self.tree_roots),
                f"directory alias escapes traversed roots: {requested}")
        return resolved


def successor_identity(repo, deadline):
    fd = directory_fd(repo)
    try:
        info = os.fstat(fd)
        require(stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid()
                and not os.listxattr(fd), "unsafe successor workspace")
    finally:
        os.close(fd)

    def git(*args):
        remaining = deadline - time.monotonic()
        require(remaining > 0, "successor authentication deadline")
        return subprocess.check_output(
            ["/usr/bin/git", "--no-optional-locks", "-c", "core.fsmonitor=false",
             "-c", "core.hooksPath=/dev/null", "-C", str(repo), *args],
            env={**BOOT_ENV, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"},
            timeout=remaining, stderr=subprocess.PIPE,
        )

    def require_clean():
        require(not git("status", "--porcelain=v1", "--untracked-files=all", "--ignored", "-z"),
                "successor workspace contains drift or extra files")

    require_clean()
    revision = git("rev-parse", "HEAD", "HEAD^{tree}").decode("ascii").splitlines()
    manifest = hashlib.sha256()
    rows = git("ls-files", "--stage", "-z").split(b"\0")[:-1]
    require(0 < len(rows) <= 4096, "successor source inventory limit")
    total = 0
    for row in rows:
        mode_hash, raw_name = row.split(b"\t", 1)
        mode, _, stage = mode_hash.split()
        name = os.fsdecode(raw_name)
        path = repo / name
        require(not Path(name).is_absolute() and ".." not in Path(name).parts
                and all(part not in name for part in ("\n", "\r", "\\"))
                and stage == b"0" and mode in (b"100644", b"100755")
                and time.monotonic() < deadline, "unsafe successor source entry")
        payload = read_config(path, 8 * MIB)
        total += len(payload)
        require(total <= 64 * MIB, "successor source byte limit")
        manifest.update(hashlib.sha256(payload).hexdigest().encode("ascii") + b"  " + raw_name + b"\n")
    require_clean()
    require(git("rev-parse", "HEAD", "HEAD^{tree}").decode("ascii").splitlines() == revision,
            "successor revision changed during authentication")
    return {"path": str(repo), "head": revision[0], "tree": revision[1],
            "tracked_count": len(rows), "manifest_sha256": manifest.hexdigest()}


def inventory(deadline, harness):
    require(harness == SUCCESSOR / "scripts/p04_harness", "unexpected successor harness path")
    successor = successor_identity(SUCCESSOR, deadline)
    cfg = read_config(VENV / "pyvenv.cfg", 4096)
    settings = dict(line.split(" = ", 1) for line in cfg.decode("ascii").splitlines())
    base = clean(Path(settings["home"])).parent
    require(settings.get("version_info") == "3.12.3" and settings.get("include-system-site-packages") == "false",
            "unexpected frozen workload site configuration")
    require(WORKLOAD_PYTHON.resolve(strict=True).is_relative_to(base), "workload interpreter escaped its base")
    stdlib = Path("/usr/lib/python3.12")
    workload_stdlib = base / "lib/python3.12"
    sites = VENV / "lib/python3.12/site-packages"
    system_path = ["/usr/lib/python312.zip", str(stdlib), str(stdlib / "lib-dynload")]
    require(sys.path == system_path and sys.version_info[:2] == (3, 12), "unexpected system interpreter import roots")
    absent = [Path("/etc/ld.so.preload"), Path("/usr/lib/python312.zip"), base / "lib/python312.zip",
              VENV / "lib64/python3.12/site-packages",
              sites / "sitecustomize.py", sites / "usercustomize.py"]
    # A lib64 alias of lib adds no new import root. An independent directory does.
    duplicate_site = VENV / "lib64/python3.12/site-packages"
    if duplicate_site.resolve() == sites:
        absent.remove(duplicate_site)
    for path in absent:
        if path.parent.exists():
            absence(path.parent.resolve(strict=True) / path.name)
        else:
            require(not os.path.lexists(path), f"unexpected optional root {path}")
    require(not list(sites.glob("*.pth")), "workload .pth requires explicit reviewed semantics")
    roots = (VENV, base, stdlib, MULTIARCH, Path("/etc/ld.so.conf.d"), Path("/etc/python3.12"))
    cache_data = read_config(LOADER_CACHE)
    cached = cache_paths(cache_data)
    cache_members = {item for members in cached.values() for item in members}
    executables = {path: path.resolve(strict=True) for path in PROGRAMS}
    direct = [LOADER_CACHE, Path("/etc/ld.so.conf"), PREPARATION, NETWORK, AUDIT,
              FROZEN_REPO / ".git/config", FROZEN_REPO / ".git/info/exclude",
              SUCCESSOR / ".git/config", SUCCESSOR / ".git/info/exclude", harness / "launch_verified.py"]
    allowed = (*roots, Path("/usr/lib"), *executables.values(), *direct)
    state = Inventory(deadline, allowed)
    for root in roots:
        state.canonical(root, traverse=True)
    for path in direct:
        state.canonical(path)
    for path, data in ((LOADER_CACHE, cache_data), (VENV / "pyvenv.cfg", cfg)):
        require(state.rows[str(path)]["sha256"] == hashlib.sha256(data).hexdigest(),
                f"configuration changed during snapshot: {path}")
    for program, resolved in executables.items():
        require(state.follow(program) == resolved and str(resolved) in state.objects, f"unexpected executable {program}")
    for path in sorted(cache_members):
        state.follow(path)
    for name in sorted(p for p, row in state.rows.items() if row["kind"] == "link"):
        state.follow(Path(name))
    require(state.rows[str(executables[WORKLOAD_PYTHON])]["sha256"]
            == "4933b6c4a8521fb3aa93856701e30b3ac2626d3c47ceb22965a3b0b422e85b44",
            "frozen workload interpreter changed")
    for alias in ("/bin", "/sbin", "/lib", "/lib64"):
        state.follow(Path(alias))
    state.follow(Path("/lib64/ld-linux-x86-64.so.2"))
    state.follow(MULTIARCH / "libseccomp.so.2")

    # Bind the dynamic names and all candidate paths. Search only the authenticated
    # program's explicit origins, the x86-64 cache and the default multiarch root.
    python_roots = (VENV, base, stdlib)
    queue = sorted({str(path) for path in executables.values()}
                   | {name for name in state.objects if any(Path(name).is_relative_to(root) for root in python_roots)}
                   | {str((MULTIARCH / "libseccomp.so.2").resolve(strict=True))})
    checked = set()
    edges = {}
    search_roots = {MULTIARCH, Path("/usr/lib")}
    while queue:
        state.available()
        path = queue.pop()
        if path in checked:
            continue
        checked.add(path)
        meta = state.objects[path]
        origin = str(Path(path).parent)
        if meta["interpreter"]:
            state.follow(Path(meta["interpreter"]))
        candidates = set()
        for search in meta.get("runpath", ()) or meta.get("rpath", ()):
            for name in search.split(":"):
                expanded = name.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
                require("$" not in expanded and expanded.startswith("/"), f"unbound ELF search token in {path}")
                candidates.add(Path(os.path.normpath(expanded)))
        search_roots.update(candidates)
        links = {}
        for needed in meta.get("needed", ()):
            if "/" in needed:
                expanded = needed.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
                require("$" not in expanded and expanded.startswith("/"), f"unbound ELF dependency in {path}")
                paths = [Path(os.path.normpath(expanded))]
            else:
                paths = [root / needed for root in sorted(candidates)]
                paths += sorted(cached.get(needed, ()))
                paths += [MULTIARCH / needed, Path("/usr/lib") / needed]
            existent = [item for item in dict.fromkeys(paths) if os.path.lexists(item)]
            # The conservative inventory includes optional native objects such as
            # package SDK plugins. A missing edge is retained as a qualification blocker.
            resolved = sorted({str(state.follow(p)) for p in existent})
            links[needed] = resolved
            queue.extend(p for p in resolved if p in state.objects and p not in checked)
        if links or meta["interpreter"]:
            edges[path] = {"elf": meta, "candidates": links}

    absent += [path / "glibc-hwcaps" for path in sorted(search_roots)]
    for path in absent:
        require(not os.path.lexists(path), f"required absence or unsupported loader variant: {path}")
    require(not list(sites.glob("*.pth")), "workload .pth appeared during the snapshot")
    controls = {}
    for name in ("/proc/sys/kernel/unprivileged_userns_clone",
                 "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                 "/proc/sys/user/max_user_namespaces", "/proc/sys/kernel/cap_last_cap"):
        try:
            with Path(name).open("rb") as stream:
                raw = stream.read(80)
        except FileNotFoundError:
            controls[name] = None
        else:
            require(raw.strip().isdigit() and len(raw) < 80, f"invalid kernel control {name}")
            controls[name] = int(raw)
    return {"schema": SCHEMA, "entries": state.rows, "absent": sorted(map(str, absent)),
            "roles": {"programs": {str(k): str(v) for k, v in executables.items()},
                      "import_roots": {"system_isb": system_path,
                                       "workload": [str(workload_stdlib), str(workload_stdlib / "lib-dynload"),
                                                    str(sites), str(SUCCESSOR / "src"), str(SUCCESSOR / "tests/unit")]},
                      "helper": str(PREPARATION), "network_helper": str(NETWORK),
                      "harness": str(harness), "loader_cache": str(LOADER_CACHE),
                      "successor": successor, "mount_sources": list(map(str, MOUNT_SOURCES)),
                      "bootstrap": str(harness / "launch_verified.py"),
                      "kernel": list(os.uname())[0:1] + list(os.uname())[2:],
                      "environment": BOOT_ENV, "kernel_controls": controls},
            "native": edges}


def require_resolved(manifest):
    for path, edge in manifest["native"].items():
        for name, candidates in edge["candidates"].items():
            require(candidates, f"unresolved native dependency {path}: {name}")
            require(len(candidates) == 1, f"ambiguous native dependency {path}: {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--harness", required=True, type=Path)
    parser.add_argument("--seconds", type=int, default=95, choices=range(1, 96), metavar="1..95")
    args = parser.parse_args()
    require(dict(os.environ) == BOOT_ENV and sys.flags.isolated and sys.flags.no_site
            and sys.dont_write_bytecode, "expected allowlisted system Python -ISB environment")
    observed = inventory(time.monotonic() + args.seconds, clean(args.harness))
    require_resolved(observed)
    sys.stdout.buffer.write(encode(observed))


if __name__ == "__main__":
    main()
