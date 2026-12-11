#!/usr/bin/env python3
"""C2 hermetic fixture runner: Owner observer, host guardian and namespace init."""

import argparse
from array import array
import errno
import fcntl
import hashlib
import itertools
import json
import os
from pathlib import Path
import select
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
FROZEN_REPO = Path("/workspaces/CityMind")
SYS_PYTHON = "/usr/bin/python3"
BOOT_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
STATE = Path("/tmp/citymind-i1-state.hermetic")
FIXTURE = "tests/evidence/test_evidence.py"
MIB = 1024**2
RESERVE = 3 * 1024**3
AGGREGATE = 64 * MIB
PER_FILE = 8 * MIB
STAGING_BYTES = 2 * MIB
EVIDENCE_BYTES = 12 * MIB
# The remaining 2 MiB outside the 48 MiB mount is the two in-memory streams.
EVIDENCE_ROOT = None
INTERVAL = 0.2
PHASE_SECONDS = {"collection": 60, "execution": 300}
RELEASE_LIMIT = 4 * MIB
CODE_NAMES = frozenset({"runner.py", "baseline.py", "containment.py", "synthetic.py",
                        "test_contract.py", "evidence_plugin.py", "execution_inputs.py", "launch_verified.py"})
INIT_BOOT = """
import fcntl, hashlib, os, sys
fd, pin, origin = sys.argv[1:4]
fd = int(fd)
seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
if fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals != seals:
    raise SystemExit("unsealed namespace runner")
try:
    payload = os.pread(fd, 1024**2 + 1, 0)
finally:
    os.close(fd)
if len(payload) > 1024**2 or hashlib.sha256(payload).hexdigest() != pin:
    raise SystemExit("namespace runner digest mismatch")
sys.argv = [origin, *sys.argv[4:]]
exec(compile(payload, origin, "exec"), {"__name__": "__main__", "__file__": origin})
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


def unique_object(rows):
    result = {}
    for key, value in rows:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def reject_json_constant(value):
    raise ValueError(f"unsupported JSON number: {value}")


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_json_constant)


def bounded_read(path, maximum, *, root_fd=None):
    path = Path(path)
    require(bool(path.name) and path.is_absolute() == (root_fd is None) and ".." not in path.parts,
            "input path is not canonical for its root")
    directory = os.open("/", os.O_DIRECTORY | os.O_CLOEXEC) if root_fd is None else os.dup(root_fd)
    try:
        for part in path.parent.parts[(1 if root_fd is None else 0):]:
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = child
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        with os.fdopen(os.open(path.name, flags, dir_fd=directory), "rb") as stream:
            first = os.fstat(stream.fileno())
            require(stat.S_ISREG(first.st_mode) and first.st_nlink == 1 and first.st_size <= maximum,
                    f"unsafe bounded input: {path}")
            raw = stream.read(maximum + 1)
            last = os.fstat(stream.fileno())
            entry = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            identity = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                                     info.st_size, info.st_mtime_ns, info.st_ctime_ns,
                                     info.st_uid, info.st_gid)
            require(len(raw) == first.st_size and identity(first) == identity(last) == identity(entry),
                    f"input drift: {path}")
            return raw, last
    finally:
        os.close(directory)


def verified_bytes(path, pin):
    raw, _ = bounded_read(path, MIB)
    require(sha(raw) == pin, f"source digest mismatch: {path.name}")
    return raw


def verified_module(name, code):
    path = HERE / f"{name}.py"
    raw = verified_bytes(path, code[path.name])
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, path, "exec"), module.__dict__)
    return module


def boot(code):
    return verified_module("baseline", code), verified_module("containment", code)


def sealed_source(name, raw):
    fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        with os.fdopen(os.dup(fd), "wb") as stream:
            stream.write(raw)
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        return fd
    except BaseException:
        os.close(fd)
        raise


def digest_pin(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def absolute_name(value):
    return (isinstance(value, str) and value.startswith("/") and not value.startswith("//") and value != "/"
            and "\0" not in value and value == str(Path(value)) and ".." not in Path(value).parts)


def validate_release(doc, now):
    require(isinstance(doc, dict) and type(doc.get("schema")) is int and doc["schema"] == 2,
            "unsupported release schema")
    require(type(doc.get("expires_unix")) is int and doc["expires_unix"] > now, "release expired or invalid")
    purpose = doc.get("purpose")
    common = {"schema", "code", "execution", "checkout", "output", "purpose", "expires_unix"}
    qualification = {"qualification_seconds"}
    fixture = {"phases", "qualification_receipt", "qualification_sha256", "qualification_release_sha256",
               "audit", "inventory", "dependencies_sha256", "evidence_parent_acl"}
    require(purpose in ("qualification", "configuration", "fixtures"), "unsupported release purpose")
    expected = common | (qualification if purpose == "qualification" else fixture)
    require(doc.keys() in (expected, expected | {"containment"}),
            "missing or unexpected release fields")
    if "containment" in doc:
        policy = doc["containment"]
        require(isinstance(policy, dict) and policy.keys() == {"version", "cgroup_parent"}
                and type(policy["version"]) is int and policy["version"] == 1
                and absolute_name(policy["cgroup_parent"])
                and Path(policy["cgroup_parent"]).is_relative_to("/sys/fs/cgroup")
                and policy["cgroup_parent"] != "/sys/fs/cgroup",
                "invalid signed scratch containment policy")
    code = doc["code"]
    require(isinstance(code, dict) and code.keys() == CODE_NAMES and all(map(digest_pin, code.values())),
            "invalid source pin set")
    execution = doc["execution"]
    pins = {"inventory_sha256", "network_preflight_sha256", "historical_helper_sha256"}
    require(isinstance(execution, dict) and execution.keys() == pins | {"inventory_schema"}
            and type(execution["inventory_schema"]) is int and execution["inventory_schema"] == 2
            and all(digest_pin(execution[key]) for key in pins), "invalid execution identity")
    checkout = doc["checkout"]
    require(isinstance(checkout, dict)
            and checkout.keys() == {"branch", "head", "tree", "index", "tracked_count",
                                    "tracked_sha256", "status", "ignored_sha256"}
            and all(digest_pin(checkout[name]) for name in ("index", "tracked_sha256", "ignored_sha256"))
            and isinstance(checkout["branch"], str) and bool(checkout["branch"])
            and all(isinstance(checkout[name], str) and len(checkout[name]) == 40
                    and all(c in "0123456789abcdef" for c in checkout[name]) for name in ("head", "tree"))
            and type(checkout["tracked_count"]) is int and checkout["tracked_count"] > 0
            and isinstance(checkout["status"], list)
            and all(isinstance(item, str) for item in checkout["status"]), "invalid frozen checkout identity")
    require(absolute_name(doc["output"]) and not Path(doc["output"]).is_relative_to(REPO)
            and not Path(doc["output"]).is_relative_to(FROZEN_REPO)
            and not Path(doc["output"]).is_relative_to("/workspaces/citymind-reports"), "invalid authorized output")
    if purpose == "qualification":
        require(type(doc["qualification_seconds"]) is int and doc["qualification_seconds"] == 150,
                "invalid qualification duration")
    else:
        require(all(digest_pin(doc[name]) for name in ("qualification_sha256", "qualification_release_sha256",
                                                     "dependencies_sha256"))
                and absolute_name(doc["qualification_receipt"])
                and isinstance(doc["audit"], dict) and isinstance(doc["evidence_parent_acl"], dict)
                and isinstance(doc["inventory"], list)
                and all(isinstance(item, str) for item in doc["inventory"])
                and isinstance(doc["phases"], dict)
                and all(isinstance(policy, dict) for policy in doc["phases"].values()), "invalid fixture data")
        require(len(doc["inventory"]) == len(set(doc["inventory"])) == 96,
                "unexpected I1 fixture inventory size or duplicates")
        stages = release_phases(doc)
        fields = {"discover_configuration"} if purpose == "configuration" else {"configuration"}
        require(all(doc["phases"][phase].keys() == fields for phase in stages),
                "unsupported or contradictory phase policy fields")


def release(path, pin):
    require(path.is_absolute() and not path.is_relative_to(REPO) and not path.is_relative_to("/tmp"),
            "invalid external release path")
    raw, metadata = bounded_read(path, RELEASE_LIMIT)
    require(stat.S_IMODE(metadata.st_mode) == 0o600 and metadata.st_uid == os.getuid()
            and sha(raw) == pin, "invalid external release input")
    doc = decode(raw)
    validate_release(doc, time.time())
    for name in sorted(CODE_NAMES):
        verified_bytes(HERE / name, doc["code"][name])
    return doc


def verify_execution(doc, deadline, baseline):
    execution = doc["execution"]
    require(dict(os.environ) == BOOT_ENV and sys.flags.isolated and sys.flags.no_site
            and sys.dont_write_bytecode and os.path.samefile("/proc/self/exe", SYS_PYTHON),
            "unexpected runner interpreter or launch environment")
    require(execution["historical_helper_sha256"] == baseline.PREPARATION_SHA,
            "historical helper differs from the accepted scope")
    verified_bytes(baseline.PREPARATION, execution["historical_helper_sha256"])
    verified_bytes(REPO / "scripts/evidence/network_preflight.sh", execution["network_preflight_sha256"])
    prep = baseline.checked_module(baseline.PREPARATION, baseline.PREPARATION_SHA, "prior_integrity")
    _, checkout = baseline.checkout(deadline, prep)
    require(checkout == doc["checkout"], "pinned checkout drift")
    verifier = verified_module("execution_inputs", doc["code"])
    observed = verifier.inventory(deadline, HERE)
    require(sha(verifier.encode(observed)) == execution["inventory_sha256"],
            "execution inventory drift")
    require(tuple(observed["roles"]["mount_sources"]) == baseline.READONLY_SOURCES,
            "worker mount sources differ from the execution inventory")
    verifier.require_resolved(observed)
    require(time.monotonic() < deadline, "execution authentication exceeded its deadline")
    return execution


def workload(baseline, phase):
    variables = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(STATE / "home"),
        "TMPDIR": str(STATE / "tmp"),
        "PYTHONPATH": f"{REPO / 'src'}:{REPO / 'tests/unit'}",
        "PYTHON_DOTENV_DISABLED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "CITYMIND_OBSERVABILITY_ENABLED": "false",
        "CITYMIND_SECURITY_EVAL_ENABLED": "false",
        "HF_HUB_OFFLINE": "1",
        "TRANSFORMERS_OFFLINE": "1",
        "HF_DATASETS_OFFLINE": "1",
        "ANONYMIZED_TELEMETRY": "False",
        "HF_HUB_DISABLE_TELEMETRY": "1",
        "CITYMIND_DB_PATH": str(STATE / "incidents.db"),
        "CITYMIND_INVESTIGATION_DB_PATH": str(STATE / "history.db"),
        "CITYMIND_CHROMA_PATH": str(STATE / "chroma"),
    }
    options = ["--collect-only", "-q"] if phase == "collection" else ["-v"]
    argv = [str(baseline.PYTHON), "-B", "-X", f"pycache_prefix={STATE / 'cache'}", "-W", "error",
            "-m", "pytest", "-p", "no:cacheprovider", "-p", "evidence_plugin",
            "--citymind-control", "/phase-control.json", *options, str(REPO / "tests/evidence")]
    return argv, variables


def init(args, doc, baseline, kernel):
    channel = socket.socket(fileno=args.fd)
    channel.set_inheritable(False)
    seconds = args.deadline - time.monotonic()
    require(seconds > 0, "expired namespace launch")
    signal.signal(signal.SIGALRM, lambda *_: os._exit(124))
    signal.setitimer(signal.ITIMER_REAL, seconds)
    os.umask(0o077)
    boundary, mount_id = kernel.prepare_root(args.root, args.scratch,
                                              baseline.READONLY_SOURCES,
                                              decode(args.parent), baseline.AUDIT, args.control,
                                              probe_directory=args.probe_directory)
    for name in ("evidence_plugin.py", "synthetic.py", "test_contract.py"):
        verified_bytes(HERE / name, doc["code"][name])
    helper = verified_bytes(REPO / "scripts/evidence/network_preflight.sh",
                            doc["execution"]["network_preflight_sha256"])
    helper_fd = sealed_source("citymind-network-preflight", helper)
    try:
        kernel.offline(baseline.PYTHON, decode(args.parent)["net"], helper_fd)
    finally:
        os.close(helper_fd)
    scratch_fd = os.open("/tmp", os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        counters = kernel.scratch_counters(scratch_fd)
        channel.sendmsg([encode({"namespaces": boundary, "scratch_mount": mount_id, "scratch": counters})],
                        [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [scratch_fd]))])
    finally:
        os.close(scratch_fd)
    require(channel.recv(16) == b"START", "guardian lost before permit")
    kernel.prctl(4, 0)  # Prevent worker access to PID 1's control descriptors.
    argv, variables = workload(baseline, args.phase)
    if doc["purpose"] == "qualification":
        case = decode(Path("/phase-control.json").read_bytes())["synthetic"]
        if case in {"Q3", "Q4-collection", "Q4"}:
            argv[-1] = str(STATE / "work/deadline_fixture.py")
        else:
            entry = "test_contract.py" if case == "Q9" else "synthetic.py"
            argv = [str(baseline.PYTHON), "-ISB", str(HERE / entry)]
            if case == "Q9":
                argv.append("-v")
                variables["CITYMIND_CONTRACT_AUTOLOAD"] = "1"
    child = subprocess.Popen(argv, cwd=STATE / "work", env=variables, stdin=subprocess.DEVNULL,
                             preexec_fn=kernel.drop_worker_authority, close_fds=True)
    poll = select.poll()
    poll.register(channel, select.POLLIN | select.POLLHUP | select.POLLERR)
    while child.poll() is None:
        if poll.poll(50):
            os._exit(125)  # PID 1 exit makes the kernel kill remaining members.
    channel.send(encode({"pytest_exit": child.returncode}))
    return 0 if child.returncode == 0 else 1


def process_members(init_pid, pid_namespace, deadline):
    """Observe the authenticated PID namespace, including reparented members."""
    with os.scandir("/proc") as processes:
        for index, entry in enumerate(processes):
            require(index < 32768 and time.monotonic() < deadline, "process inventory limit")
            if not entry.name.isascii() or not entry.name.isdecimal():
                continue
            pid = int(entry.name)
            if pid == init_pid:
                continue
            try:
                status = dict(line.split(":", 1) for line in (Path(entry.path) / "status").read_text().splitlines())
                # Workers inherit the mapped host UID. A nested PID namespace
                # also has at least one PID beyond the observer's namespace.
                if (int(status["Uid"].split()[0]) != os.getuid()
                        or len(status["NSpid"].split()) < 2):
                    continue
                if status["State"].split()[0] in {"Z", "X"} and int(status["Threads"]) == 1:
                    continue
                try:
                    namespace = os.readlink(f"/proc/{pid}/ns/pid")
                except FileNotFoundError:
                    require(not (Path(entry.path) / "status").exists(),
                            "live process lost its PID namespace identity")
                    continue
                if namespace == pid_namespace:
                    yield pid
            except (FileNotFoundError, ProcessLookupError):
                continue


def regular_marker(directory, name, *, root_fd=None):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(directory, flags) if root_fd is None else os.dup(root_fd)
    try:
        require(".." not in Path(name).parts and not Path(name).is_absolute(), "invalid relative marker path")
        # Open intermediate directories without following worker-created links.
        for part in Path(name).parts[:-1]:
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                return False
            os.close(fd)
            fd = child
        try:
            info = os.stat(Path(name).name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        require(stat.S_ISREG(info.st_mode), "invalid marker leaf")
        return True
    finally:
        os.close(fd)


def verify_worker_limits(limits):
    expected = {"Max file size": (str(PER_FILE), str(PER_FILE)), "Max core file size": ("0", "0")}
    observed = {}
    for line in limits:
        for name in expected:
            if line.startswith(name + " "):
                require(name not in observed, "duplicate worker resource limit")
                observed[name] = tuple(line[len(name):].split())
    require(observed == {name: (*values, "bytes") for name, values in expected.items()},
            "worker resource limits differ from required hard and soft limits")


def deleted_mapping_keys(lines, device, deadline):
    """Identify deleted mapping candidates on the scratch backing device."""
    device_pair = (os.major(device), os.minor(device))
    for count, line in enumerate(lines):
        require(count < 16384 and time.monotonic() < deadline, "mapping inventory limit")
        fields = line.rstrip("\n").split(maxsplit=5)
        require(len(fields) >= 5, "invalid mapping record")
        if len(fields) != 6 or not fields[5].endswith(" (deleted)") or fields[4] == "0":
            continue
        major, minor = (int(value, 16) for value in fields[3].split(":"))
        if (major, minor) == device_pair:
            yield fields[0], int(fields[4])


def account_deleted_mappings(pid, device, deadline, entries, deleted, add, *, process_fd=None, opaque=None):
    if process_fd is None:
        fd = os.open(f"/proc/{pid}", os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            account_deleted_mappings(pid, device, deadline, entries, deleted, add, process_fd=fd, opaque=opaque)
        finally:
            os.close(fd)
        return
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open("maps", flags, dir_fd=process_fd), "r",
                   encoding="utf-8", errors="surrogateescape") as mappings:
        for interval, inode in deleted_mapping_keys(mappings, device, deadline):
            key = (device, inode)
            if key not in entries:
                try:
                    metadata = os.stat(f"map_files/{interval}", dir_fd=process_fd)
                except OSError as exc:
                    if opaque is not None and exc.errno in {errno.EPERM, errno.EACCES}:
                        opaque.add(key)
                        continue
                    raise RuntimeError("mapped-only deleted scratch allocation is unobservable") from exc
                require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 0
                        and (metadata.st_dev, metadata.st_ino) == key,
                        "deleted mapping identity changed during sampling")
                add(metadata)
            deleted.add(key)


def require_mapping_device(device, mounts):
    major_minor = f"{os.major(device)}:{os.minor(device)}"
    types = {after.split()[0] for line in mounts
             for before, sep, after in (line.partition(" - "),)
             if sep and before.split()[2] == major_minor}
    require(types and "overlay" not in types, "unsupported scratch mapping device")


class Storage:
    def __init__(self, state, output):
        self.state = state
        self.output = output
        self.device = state.stat().st_dev
        self.peak = [0, 0]
        self.minimum_free = None
        self.max_gap = 0
        self.mapping_device_verified = False
        self.last = None
        self.last_deleted = {"inodes": 0, "logical": 0, "allocated": 0}
        self.scratch_fd = None
        self.verified_scratch = None
        self.opaque_peak = 0

    def sample(self, *, init_pid=None, pid_namespace=None, scratch_mount=None):
        now = time.monotonic()
        if self.last is not None:
            self.max_gap = max(self.max_gap, now - self.last)
        self.last = now
        entries = {}

        def add(st):
            if stat.S_ISREG(st.st_mode):
                require(st.st_size <= PER_FILE, "artifact exceeds per-file limit")
            key = (st.st_dev, st.st_ino)
            old_logical, old_allocated = entries.get(key, (0, 0))
            entries[key] = (max(old_logical, st.st_size), max(old_allocated, st.st_blocks * 512))
            require(len(entries) <= 16384, "storage inventory limit")

        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

        def walk(directory, depth=0):
            require(depth <= 64, "storage path depth limit")
            add(os.fstat(directory))
            with os.scandir(directory) as children:
                for child in children:
                    require(time.monotonic() - now < INTERVAL, "storage inventory exceeded sampling interval")
                    try:
                        before = child.stat(follow_symlinks=False)
                        if not stat.S_ISDIR(before.st_mode):
                            add(before)
                            continue
                        sub = os.open(child.name, flags, dir_fd=directory)
                    except FileNotFoundError:
                        continue  # The matching open inode is sampled separately.
                    try:
                        opened = os.fstat(sub)
                        require((before.st_dev, before.st_ino) == (opened.st_dev, opened.st_ino),
                                "storage directory identity changed during sampling")
                        walk(sub, depth + 1)
                    finally:
                        os.close(sub)

        for root in (self.state, self.output):
            directory = os.open(root, flags)
            try:
                walk(directory)
            finally:
                os.close(directory)
        if self.scratch_fd is not None:
            require(self.verified_scratch is not None, "missing bounded scratch verifier")
            self.verified_scratch(self.scratch_fd)
            walk(self.scratch_fd)

        # A regular deleted inode is attributable only to this phase's
        # verified scratch mount. PID 1 holds no worker allocations.
        deleted = set()
        opaque = set() if self.verified_scratch is not None else None
        if init_pid is not None:
            require(pid_namespace is not None, "missing authenticated PID namespace")
            if not self.mapping_device_verified and self.verified_scratch is None:
                with Path("/proc/self/mountinfo").open() as mounts:
                    require_mapping_device(self.device, mounts)
                self.mapping_device_verified = True
            process_count = 0
            read_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
            for pid in process_members(init_pid, pid_namespace, now + INTERVAL):
                process_count += 1
                require(process_count <= 1024, "process inventory limit")
                try:
                    process_fd = os.open(f"/proc/{pid}", flags)
                except FileNotFoundError:
                    continue
                try:
                    require(os.readlink("ns/pid", dir_fd=process_fd) == pid_namespace,
                            "process identity changed during sampling")
                    with os.fdopen(os.open("limits", read_flags, dir_fd=process_fd), "r") as limits:
                        verify_worker_limits(limits)
                    tasks = os.open("task", flags, dir_fd=process_fd)
                    try:
                        names = os.listdir(tasks)
                        require(0 < len(names) <= 1024 and str(pid) in names,
                                "missing or excessive task inventory")
                        with os.fdopen(os.open("status", read_flags, dir_fd=process_fd), "r") as status:
                            require(any(line.startswith("State:") and line.split()[1] not in {"Z", "X"}
                                        for line in status), "process leader unavailable for mapping observation")
                        for name in names:
                            require(time.monotonic() - now < INTERVAL, "task inventory deadline")
                            task = os.open(name, flags, dir_fd=tasks)
                            try:
                                descriptors = os.open("fd", flags, dir_fd=task)
                                try:
                                    with os.scandir(descriptors) as files:
                                        for count, fd in enumerate(files):
                                            require(count < 4096 and time.monotonic() - now < INTERVAL,
                                                    "descriptor inventory limit")
                                            try:
                                                st = fd.stat()
                                                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 0:
                                                    continue
                                                info_fd = os.open(f"fdinfo/{fd.name}", read_flags, dir_fd=task)
                                                with os.fdopen(info_fd, "r") as stream:
                                                    info = stream.read(4097)
                                                require(len(info) <= 4096, "oversized descriptor metadata")
                                                ids = [row for row in info.splitlines() if row.startswith("mnt_id:")]
                                                require(ids == [f"mnt_id:\t{scratch_mount}"]
                                                        and st.st_dev == self.device,
                                                        "unattributed deleted open file")
                                                require(fd.stat() == st,
                                                        "deleted open descriptor changed during sampling")
                                                add(st)
                                                deleted.add((st.st_dev, st.st_ino))
                                            except FileNotFoundError:
                                                continue
                                finally:
                                    os.close(descriptors)
                            finally:
                                os.close(task)
                        require(set(os.listdir(tasks)) == set(names), "task inventory changed during sampling")
                        account_deleted_mappings(pid, self.device, now + INTERVAL, entries, deleted, add,
                                                 process_fd=process_fd, opaque=opaque)
                        with os.fdopen(os.open("status", read_flags, dir_fd=process_fd), "r") as status:
                            require(any(line.startswith("State:") and line.split()[1] not in {"Z", "X"}
                                        for line in status), "process leader exited during mapping observation")
                    finally:
                        os.close(tasks)
                except FileNotFoundError:
                    try:
                        os.stat("stat", dir_fd=process_fd, follow_symlinks=False)
                    except (FileNotFoundError, ProcessLookupError):
                        pass
                    else:
                        raise RuntimeError("live process lost a required accounting view")
                finally:
                    os.close(process_fd)
        usage = [sum(row[index] for row in entries.values()) for index in (0, 1)]
        self.peak = [max(old, current) for old, current in zip(self.peak, usage, strict=True)]
        require((usage[1] if self.verified_scratch is not None else max(usage)) <= AGGREGATE,
                "aggregate transient storage limit")
        if opaque is not None:
            self.opaque_peak = max(self.opaque_peak, len(opaque - deleted))
        free = min(shutil.disk_usage(path).free for path in (REPO, self.state, self.output))
        self.minimum_free = free if self.minimum_free is None else min(free, self.minimum_free)
        require(free >= RESERVE, "filesystem reserve breached")
        self.last_deleted = {"inodes": len(deleted),
                             "logical": sum(entries[key][0] for key in deleted),
                             "allocated": sum(entries[key][1] for key in deleted)}
        return self.last_deleted["logical"]

    def results(self):
        return {"logical_peak": self.peak[0], "allocated_peak": self.peak[1],
                "minimum_free": self.minimum_free, "max_sampling_gap": self.max_gap,
                "opaque_mapped_inode_peak": self.opaque_peak}


def received_identity(channel, *, expect_scratch):
    data, messages, flags, _ = channel.recvmsg(
        8192, socket.CMSG_SPACE(12) + socket.CMSG_SPACE(4), socket.MSG_CMSG_CLOEXEC)
    handles = []
    credentials = []
    try:
        for level, kind, payload in messages:
            values = array("i")
            values.frombytes(payload)
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                handles.extend(values)
            elif (level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
                credentials.append(values)
        require(data and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                and len(credentials) == 1 and len(handles) == int(expect_scratch)
                and len(messages) == 1 + int(expect_scratch),
                "missing or unexpected namespace credentials and scratch handle")
        creds, = credentials
        require(len(creds) == 3 and tuple(creds[1:]) == (1000, 1000), "unexpected init credentials")
        decoded = decode(data)
        return creds[0], decoded, handles.pop() if handles else None
    finally:
        for fd in handles:
            os.close(fd)


def pidfd_dead(fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    events = poll.poll(0)
    require(not any(mask & (select.POLLNVAL | select.POLLERR) for _, mask in events),
            "invalid process wait handle")
    return any(mask & select.POLLIN for _, mask in events)


def trusted_storage_bytes(root):
    logical = allocated = 0
    count = 0
    for path in itertools.chain((root,), root.rglob("*")):
        info = path.lstat()
        count += 1
        require(count <= 512 and (stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                                 or stat.S_ISREG(info.st_mode)), "invalid trusted storage inventory")
        logical += info.st_size
        allocated += info.st_blocks * 512
    return max(logical, allocated)


def publish(path, raw):
    require(len(raw) <= PER_FILE, "output artifact is too large")
    if EVIDENCE_ROOT is not None:
        require(path.is_relative_to(EVIDENCE_ROOT) and path.parent.resolve(strict=True) == path.parent,
                "publication outside the bound evidence directory")
        block = os.statvfs(EVIDENCE_ROOT).f_frsize
        require(block > 0 and trusted_storage_bytes(EVIDENCE_ROOT) + ((len(raw) + block - 1) // block + 1) * block
                <= EVIDENCE_BYTES, "protected evidence storage limit")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open(path.parent, flags)
    stage = f".{path.name}.{os.urandom(16).hex()}.pending"
    try:
        fd = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            st = os.fstat(stream.fileno())
        os.link(stage, path.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        os.unlink(stage, dir_fd=directory)
        os.fsync(directory)
        content, info = bounded_read(path, PER_FILE)
        require((st.st_dev, st.st_ino) == (info.st_dev, info.st_ino)
                and stat.S_IMODE(info.st_mode) == 0o600 and content == raw,
                "published artifact identity mismatch")
        if EVIDENCE_ROOT is not None:
            require(trusted_storage_bytes(EVIDENCE_ROOT) <= EVIDENCE_BYTES,
                    "protected evidence storage limit exceeded at publication")
        return {"name": path.name, "sha256": sha(content), "device": info.st_dev, "inode": info.st_ino}
    finally:
        os.close(directory)


def ledger(path, approved, phase, order, *, root_fd=None):
    raw, _ = bounded_read(path, MIB, root_fd=root_fd)
    outcome = decode(raw)
    observed = outcome["order"]
    require(len(observed) == len(set(observed)) == len(approved["inventory"])
            and set(observed) == set(approved["inventory"]), "fixture ledger inventory mismatch")
    expected = []
    if phase == "execution":
        require(observed == order, "fixture execution collection order drift")
        for item in order:
            node_id = item.removeprefix("tests/evidence/")
            expected.extend([node_id, name, True] for name in ("start", "setup", "call", "teardown", "finish"))
    policy = outcome["configuration"] if approved.get("discover_configuration") else approved["configuration"]
    require(outcome["pytest_exit"] == 0 and not outcome["problems"]
            and outcome["configuration"] == outcome["final_configuration"] == policy
            and outcome["events"] == expected, "fixture ledger is incomplete or non-successful")
    return raw, observed


def secure_cleanup(path, identity):
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        require((st.st_dev, st.st_ino) == identity and stat.S_ISDIR(st.st_mode)
                and shutil.rmtree.avoids_symlink_attacks, "cleanup ownership not established")
        shutil.rmtree(path.name, dir_fd=parent)
        try:
            os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise RuntimeError("cleanup did not remove the owned root")
    finally:
        os.close(parent)


def create_private_output(output):
    """Create the authorized leaf under an existing Owner-private parent."""
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
            and not output.is_relative_to(REPO) and not output.is_relative_to(FROZEN_REPO)
            and not output.is_relative_to("/workspaces/citymind-reports"), "invalid report destination")
    fd = os.open(output.parent, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700
                and not os.listxattr(fd), "output parent must be Owner-private and ACL-free")
        os.mkdir(output.name, mode=0o700, dir_fd=fd)
        leaf = os.open(output.name, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        try:
            info = os.fstat(leaf)
            on_path = output.lstat()
            require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700
                    and not os.listxattr(leaf)
                    and (info.st_dev, info.st_ino) == (on_path.st_dev, on_path.st_ino),
                    "unsafe output leaf")
        finally:
            os.close(leaf)
    finally:
        os.close(fd)


def private_scratch_root(prefix):
    path = Path(tempfile.mkdtemp(prefix=prefix, dir="/tmp"))
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid(),
                "unexpected transient root metadata")
        for acl in ("system.posix_acl_access", "system.posix_acl_default"):
            if acl in os.listxattr(fd):
                os.removexattr(fd, acl)
        require(not os.listxattr(fd), "unexpected transient root attributes")
    finally:
        os.close(fd)
    return path


def capture_network_evidence(scratch):
    raw, _ = (bounded_read("network.log", MIB, root_fd=scratch) if isinstance(scratch, int)
              else bounded_read(scratch / "network.log", MIB))
    require(raw, "offline preflight evidence is empty")
    return raw


class PhaseFailure(RuntimeError):
    def __init__(self, classification):
        super().__init__(classification)
        self.classification = classification
        self.record = None


def require_phase_active(now, deadline, phase, observer_ready=False):
    if observer_ready:
        raise PhaseFailure("OBSERVER_LOST")
    if now >= deadline:
        raise PhaseFailure(f"{phase.upper()}_TIMEOUT")


def teardown_phase(launcher, init_fd, descendants, deadline):
    result = {"init_terminated": None, "launcher_reaped": False,
              "launcher_exit": None, "descendants_terminated": None,
              "init_sigkill_sent": False, "launcher_kill_requested": False}
    end = min(deadline, time.monotonic() + 2)
    if init_fd is not None and not pidfd_dead(init_fd):
        try:
            signal.pidfd_send_signal(init_fd, signal.SIGKILL)
            result["init_sigkill_sent"] = True
        except ProcessLookupError:
            pass
    if launcher.poll() is None:
        launcher.kill()
        result["launcher_kill_requested"] = True
    try:
        result["launcher_exit"] = launcher.wait(timeout=max(0, end - time.monotonic()))
        result["launcher_reaped"] = True
    except subprocess.TimeoutExpired:
        pass
    if init_fd is not None:
        poller = select.poll()
        poller.register(init_fd, select.POLLIN)
        poller.poll(max(0, int((end - time.monotonic()) * 1000)))
        result["init_terminated"] = pidfd_dead(init_fd)
    if descendants:
        result["descendants_terminated"] = all(pidfd_dead(fd) for fd in descendants.values())
    return result


def arm_death_probe(channel, launcher, init_pid, init_fd, descendants, permitted):
    require(init_fd is not None and not pidfd_dead(init_fd) and launcher.poll() is None,
            "cannot arm death probe with stale process identity")
    guardian_fd = os.pidfd_open(os.getpid())
    try:
        launcher_fd = os.pidfd_open(launcher.pid)
        try:
            handles = array("i", [init_fd, launcher_fd, guardian_fd, *descendants.values()])
            members = [init_pid, launcher.pid, os.getpid(), *descendants]
            require(len(set(members)) == len(members), "ambiguous death probe process identity")
            channel.sendmsg([encode({"members": members, "startup_permitted": permitted})],
                            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, handles)])
        finally:
            os.close(launcher_fd)
    finally:
        os.close(guardian_fd)


def receive_death_probe(channel):
    data, ancillary, flags, _ = channel.recvmsg(
        8192, socket.CMSG_SPACE(256 * array("i").itemsize), socket.MSG_CMSG_CLOEXEC)
    handles = array("i")
    try:
        for level, kind, value in ancillary:
            require((level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS),
                    "unexpected death probe control message")
            handles.frombytes(value)
        require(data and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC),
                "incomplete death probe handoff")
        record = decode(data)
        members = record["members"]
        require(type(record["startup_permitted"]) is bool and len(handles) == len(members)
                and len(handles) >= 3 and len(set(members)) == len(members),
                "invalid death probe handle count")
        for pid, fd in zip(members, handles, strict=True):
            info = Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
            require(type(pid) is int and pid > 0 and f"Pid:\t{pid}" in info and not pidfd_dead(fd),
                    "invalid, stale or mismatched death probe handle")
        return record, list(handles)
    except BaseException:
        for fd in handles:
            os.close(fd)
        raise


def group_name(args, phase):
    return f"citymind-{args.release_sha256[:24]}-{phase}"


def run_phase(args, doc, baseline, kernel, phase, scratch_root, output, storage, order, case=None, arm=None, synthetic_configuration=None):
    parent = Path(doc["containment"]["cgroup_parent"])
    group = kernel.PhaseGroup(parent, group_name(args, case or phase))
    try:
        return run_bounded_phase(args, doc, baseline, kernel, phase, scratch_root, output,
                                 storage, order, group, case, arm, synthetic_configuration)
    finally:
        if storage.scratch_fd is not None:
            os.close(storage.scratch_fd)
            storage.scratch_fd = storage.verified_scratch = None
        if not group.closed:
            group.close(args.deadline, recover=True)


def run_bounded_phase(args, doc, baseline, kernel, phase, scratch_root, output, storage, order,
                      group, case, arm, synthetic_configuration):
    start = time.monotonic()
    case_seconds = 4 if case in {"Q3", "Q4", "Q4-collection"} else 20 if case == "Q9" else 12
    deadline = min(start + (case_seconds if case else PHASE_SECONDS[phase]), args.deadline - 3)
    phase_deadline = deadline
    require(start < deadline, "no time available for a new phase")
    directory = scratch_root / (case or phase)
    directory.mkdir()
    scratch = directory / "scratch"
    root = directory / "root"
    scratch.mkdir()
    root.mkdir()
    control = directory / "control.json"
    private_state = scratch / STATE.name
    private_state.mkdir()
    for name in ("work", "home", "tmp", "cache"):
        (private_state / name).mkdir()
    (private_state / "work/evidence_plugin.py").symlink_to(HERE / "evidence_plugin.py")
    if case in {"Q3", "Q4-collection", "Q4"}:
        target = STATE / "work/deadline_fixture.py"
        fixture = private_state / "work/deadline_fixture.py"
        fixture.write_text(
            "from pathlib import Path\nimport time\n"
            f"state = Path({str(STATE)!r})\n"
            "def test_deadline():\n"
            "    (state / 'execution-started').touch()\n"
            "    time.sleep(20)\n"
            + ("(state / 'collection-started').touch()\ntime.sleep(20)\n" if case == "Q3" else ""),
            encoding="utf-8",
        )
        content = {"synthetic": case, "phase": phase, "file": str(target),
                   "canonical_file": str(target), "inventory": [f"{target}::test_deadline"],
                   "ledger": str(STATE / "ledger.json"), "order": order}
        if phase == "collection":
            content["discover_configuration"] = True
        else:
            content["configuration"] = synthetic_configuration
    elif case:
        content = {"synthetic": case, "phase": phase}
    else:
        content = {**doc["phases"][phase], "phase": phase, "order": order,
                   "file": str(REPO / FIXTURE), "canonical_file": FIXTURE,
                   "inventory": doc["inventory"], "ledger": str(STATE / "ledger.json")}
    control_bytes = encode(content)
    control.write_bytes(control_bytes)
    probe_directory = None
    if case == "Q1":
        probe_directory = directory / "disposable-readonly"
        probe_directory.mkdir()
        (probe_directory / "sentinel").write_bytes(b"CityMind disposable sentinel")
        probe_identity = baseline.identity((probe_directory / "sentinel").lstat())
    control_identity = baseline.identity(control.lstat())
    require(trusted_storage_bytes(scratch_root) <= STAGING_BYTES, "trusted phase staging limit")
    parent = kernel.namespace_identifiers()
    stdout = bytearray()
    stderr = bytearray()
    ready = terminal = init_pid = init_fd = scratch_mount = pid_namespace = None
    pid_namespace_fd = None
    network = None
    caused_death = None
    permitted = False
    failure = None
    descendants = {}
    observed_deleted_open = None
    guardian, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with guardian, child, selectors.DefaultSelector() as streams:
        guardian.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        argv = ["/usr/bin/unshare", "--user", "--map-root-user", "--pid", "--net", "--mount",
                "--fork", "--kill-child=SIGKILL", "--", SYS_PYTHON, "-ISB", "-c", INIT_BOOT,
                str(args.runner_fd), doc["code"]["runner.py"], __file__, "--release", str(args.release), "--release-sha256", args.release_sha256, "init",
                "--root", str(root), "--scratch", str(scratch), "--control", str(control),
                "--parent", encode(parent).decode(), "--phase", phase, "--deadline",
                str(deadline),
                "--fd", str(child.fileno())]
        if probe_directory is not None:
            argv.extend(("--probe-directory", str(probe_directory)))
        launcher = subprocess.Popen(argv, env=BOOT_ENV, cwd="/", stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    pass_fds=(child.fileno(), args.runner_fd), preexec_fn=group.attach)
        child.close()
        try:
            streams.register(guardian, selectors.EVENT_READ, "control")
            streams.register(args.fd, selectors.EVENT_READ, "observer")
            for pipe, target in ((launcher.stdout, stdout), (launcher.stderr, stderr)):
                os.set_blocking(pipe.fileno(), False)
                streams.register(pipe, selectors.EVENT_READ, target)
            next_sample = start
            while set(streams.get_map()) - {args.fd} or launcher.poll() is None:
                now = time.monotonic()
                require_phase_active(now, deadline, phase)
                if case and init_pid is not None:
                    if (case == "Q8" and observed_deleted_open is None
                            and regular_marker(scratch, "deleted-open", root_fd=storage.scratch_fd)):
                        deleted = storage.sample(init_pid=init_pid, pid_namespace=pid_namespace, scratch_mount=scratch_mount)
                        if deleted:
                            expected = decode(bounded_read("deleted-open", 256, root_fd=storage.scratch_fd)[0])
                            require(expected.keys() == {"logical", "allocated"}
                                    and expected["logical"] == MIB
                                    and storage.last_deleted == {"inodes": 1, **expected},
                                    "deleted scratch allocation was double counted or undercounted")
                            observed_deleted_open = storage.last_deleted.copy()
                    if regular_marker(scratch, "descendant-ready", root_fd=storage.scratch_fd) and not descendants:
                        for member in process_members(init_pid, pid_namespace, now + INTERVAL):
                            if member != init_pid:
                                try:
                                    handle = os.pidfd_open(member)
                                    try:
                                        require(os.readlink(f"/proc/{member}/ns/pid") == pid_namespace
                                                and not pidfd_dead(handle),
                                                "descendant identity changed before pinning")
                                    except BaseException:
                                        os.close(handle)
                                        raise
                                    descendants[member] = handle
                                except ProcessLookupError:
                                    continue
                        require(descendants, "synthetic descendant not observed")
                        if case == "Q6-init":
                            signal.pidfd_send_signal(init_fd, signal.SIGKILL)
                            caused_death = "init"
                        if case == "Q6-launcher":
                            launcher.kill()
                            caused_death = "launcher"
                        if case in {"Q7-guardian", "Q7-observer"}:
                            arm_death_probe(arm, launcher, init_pid, init_fd, descendants, permitted)
                if now >= next_sample:
                    require(now - next_sample < INTERVAL, "missed storage sampling observation")
                    group.observe()
                    if init_pid is not None:
                        group.verify_members(launcher.pid, init_pid, pid_namespace)
                    storage.sample(init_pid=init_pid, pid_namespace=pid_namespace, scratch_mount=scratch_mount)
                    next_sample += INTERVAL
                for event, _ in streams.select(max(0, min(deadline, next_sample) - time.monotonic())):
                    target = event.data
                    if target == "observer":
                        require_phase_active(time.monotonic(), deadline, phase, observer_ready=True)
                    if target == "control":
                        if not guardian.recv(1, socket.MSG_PEEK):
                            streams.unregister(guardian)
                            continue
                        pid, value, received_fd = received_identity(guardian, expect_scratch=init_pid is None)
                        if init_pid is None:
                            storage.scratch_fd = received_fd
                            require(value.keys() == {"namespaces", "scratch_mount", "scratch"}
                                    and type(value["scratch_mount"]) is int, "invalid init handshake")
                            opened = os.pidfd_open(pid)
                            init_fd = opened
                            proc = kernel.status(f"/proc/{pid}/status")
                            require(not pidfd_dead(init_fd) and int(proc["PPid"]) == launcher.pid
                                    and proc["NSpid"].split()[-1] == "1"
                                    and value["namespaces"] == kernel.namespace_identifiers(pid)
                                    and all(value["namespaces"][name] != parent[name] for name in parent),
                                    "unable to bind verified namespace PID 1")
                            ready = value
                            scratch_mount = value["scratch_mount"]
                            pid_namespace = value["namespaces"]["pid"]
                            # Keep the authenticated namespace identity live until teardown.
                            pid_namespace_fd = os.open(f"/proc/{pid}/ns/pid", os.O_RDONLY | os.O_CLOEXEC)
                            require(os.readlink(f"/proc/self/fd/{pid_namespace_fd}") == pid_namespace
                                    and not pidfd_dead(init_fd), "namespace identity changed before pinning")
                            init_pid = pid
                            with Path(f"/proc/{pid}/mountinfo").open() as mounts:
                                observed_scratch = kernel.verify_scratch(received_fd, mounts, scratch_mount)
                            require(observed_scratch == value["scratch"], "scratch filesystem changed before permit")
                            group.observe((launcher.pid, init_pid))
                            storage.device = os.fstat(received_fd).st_dev
                            storage.verified_scratch = kernel.scratch_counters
                            storage.sample(init_pid=init_pid, pid_namespace=pid_namespace, scratch_mount=scratch_mount)
                            require(time.monotonic() < deadline and not pidfd_dead(init_fd),
                                    "init unavailable before permit")
                            network = capture_network_evidence(received_fd)
                            if case in {"Q7-guard-before", "Q7-observer-before"}:
                                arm_death_probe(arm, launcher, init_pid, init_fd, descendants, permitted)
                            else:
                                guardian.send(b"START")
                                permitted = True
                        else:
                            require(pid == init_pid and terminal is None and value.keys() == {"pytest_exit"},
                                    "unexpected init terminal message")
                            terminal = value
                        continue
                    data = os.read(event.fd, 65536)
                    if data:
                        target.extend(data)
                        require(len(target) <= MIB, f"{phase} raw stream exceeded 1 MiB")
                    else:
                        streams.unregister(event.fileobj)
            require_phase_active(time.monotonic(), deadline, phase)
            try:
                launcher_status = launcher.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                raise PhaseFailure(f"{phase.upper()}_TIMEOUT") from exc
            require(init_fd is not None and pidfd_dead(init_fd), "namespace teardown unverified")
            require_phase_active(time.monotonic(), deadline, phase)
            require(all(pidfd_dead(fd) for fd in descendants.values()), "namespace descendant survived teardown")
            events = group.observe()
        except Exception as exc:
            failure = exc if isinstance(exc, PhaseFailure) else PhaseFailure("PHASE_ERROR")
            if failure is not exc:
                failure.__cause__ = exc
        finally:
            guardian.close()
            teardown = {}
            publication = {}
            try:
                teardown = teardown_phase(launcher, init_fd, descendants, args.deadline)
                teardown["resource_events"] = group.observe(require_success=False)
                group.close(min(args.deadline, time.monotonic() + 1))
                teardown["cgroup_removed"] = True
                if teardown["resource_events"] != group.initial:
                    failure = PhaseFailure("RESOURCE_LIMIT")
            except Exception:
                failure = failure or PhaseFailure("TEARDOWN_ERROR")
            finally:
                if init_fd is not None:
                    os.close(init_fd)
                if pid_namespace_fd is not None:
                    os.close(pid_namespace_fd)
                for fd in descendants.values():
                    os.close(fd)
                launcher.stdout.close()
                launcher.stderr.close()
                for suffix, raw in (("stdout", stdout), ("stderr", stderr), ("network.log", network)):
                    if raw is None or (suffix == "network.log" and failure is None):
                        continue
                    try:
                        publication[suffix] = publish(output / f"{case or phase}.{suffix}", raw[:MIB])
                    except Exception:
                        publication[suffix] = None
                        failure = failure or PhaseFailure("PUBLICATION_ERROR")
            if failure is not None:
                failure.record = {"phase": phase, "classification": failure.classification,
                                  "startup_permitted": permitted, "teardown": teardown,
                                  "cleanup": "retained", "publication": publication}
                if case in {"Q3", "Q4"}:
                    for phase_name in PHASE_SECONDS:
                        try:
                            observed = regular_marker(scratch, f"{STATE.name}/{phase_name}-started",
                                                      root_fd=storage.scratch_fd) if storage.scratch_fd is not None else None
                        except (OSError, RuntimeError):
                            observed = None
                        failure.record[f"{phase_name}_started"] = observed
                publish(output / f"{case or phase}.failure.json", encode(failure.record))
                raise failure
    if case:
        if probe_directory is not None:
            path = probe_directory / "sentinel"
            raw, info = bounded_read(path, MIB)
            require(raw == b"CityMind disposable sentinel" and baseline.identity(info) == probe_identity
                    and set(item.name for item in probe_directory.iterdir()) == {"sentinel"},
                    "disposable mount probe changed protected state")
        payload, info = bounded_read(control, MIB)
        require(payload == control_bytes and baseline.identity(info) == control_identity,
                "synthetic protected sentinel changed")
        if case in {"Q1", "Q2-pass", "Q4-collection", "Q5", "Q8", "Q9"}:
            require(launcher_status == 0 and terminal == {"pytest_exit": 0}, "synthetic success case failed")
        if case == "Q2-fail":
            require(launcher_status == 1 and terminal == {"pytest_exit": 7}, "lost intentional exit 7")
        if case in {"Q6-init", "Q6-launcher"}:
            require(launcher_status != 0 and terminal is None and caused_death is not None,
                    "synthetic failure case appeared successful")
        if case == "Q8":
            require(observed_deleted_open, "deleted-open synthetic allocation was not sampled")
            payload, _ = bounded_read("bounded-scratch-passed", 64, root_fd=storage.scratch_fd)
            require(payload == b"blocks,inodes,mapped-only\n", "kernel scratch pressure evidence is missing")
        if case in {"Q2-pass", "Q2-fail", "Q5"}:
            require(descendants, "synthetic descendants were not observed before teardown")
        require(network is not None, "missing pre-permit network evidence")
        network_artifact = publish(output / f"{case}.network.log", network)
        report = {"case": case, "launcher_exit": launcher_status, "worker": terminal,
                "network": network_artifact,
                "cause": caused_death, "descendants_observed": len(descendants), "boundary": ready,
                "deleted_open_sample": observed_deleted_open,
                "start": start, "phase_deadline": phase_deadline, "finish": time.monotonic(),
                  "storage": storage.results(), "resource_events": events, "cgroup_removed": True}
        if case == "Q4-collection":
            raw, observed = ledger(Path(STATE.name) / "ledger.json", content, phase, order,
                                   root_fd=storage.scratch_fd)
            report["order"] = observed
            report["configuration"] = decode(raw)["configuration"]
            report["ledger"] = publish(output / f"{case}.ledger.json", raw)
        return report
    require(launcher_status == 0 and terminal == {"pytest_exit": 0},
            f"{phase} did not exit cleanly (launcher={launcher_status}, init={terminal})")
    raw, observed = ledger(Path(STATE.name) / "ledger.json", content, phase, order,
                           root_fd=storage.scratch_fd)
    artifacts = [publish(output / f"{phase}.ledger.json", raw)]
    require(network is not None, "missing pre-permit network evidence")
    artifacts.append(publish(output / f"{phase}.network.log", network))
    for suffix in ("stdout", "stderr"):
        payload, info = bounded_read(output / f"{phase}.{suffix}", MIB)
        artifacts.append({"name": f"{phase}.{suffix}", "sha256": sha(payload),
                          "device": info.st_dev, "inode": info.st_ino})
    storage.sample()
    end = time.monotonic()
    require(end < deadline, "phase artifacts completed outside the phase deadline")
    command, env = workload(baseline, phase)
    return observed, {"phase": phase, "start": start, "deadline": deadline, "finish": end,
                      "argv": command, "cwd": str(STATE / "work"), "environment": env,
                      "boundary": ready, "init_pid": init_pid, "launcher_exit": launcher_status,
                      "teardown": "init pidfd readable and launcher reaped",
                      "pytest_exit": terminal["pytest_exit"], "artifacts": artifacts,
                      "resource_events": events, "cgroup_removed": True}


def integrity(doc, deadline, baseline):
    audit = baseline.audit()
    require(audit == doc["audit"], "audit identity, hash or xattr policy drift")
    prep = baseline.checked_module(baseline.PREPARATION, baseline.PREPARATION_SHA, "prior_integrity")
    tracked, checkout = baseline.checkout(deadline, prep)
    require(checkout == doc["checkout"], "pinned checkout drift")
    history = baseline.historical(deadline, prep, tracked, doc["evidence_parent_acl"])
    retained = prep.retained_state()
    fixture_ids = tuple(prep.inventory())
    require(list(fixture_ids) == doc["inventory"]
            and sha(encode(fixture_ids)) == baseline.FIXTURE_SHA, "pinned inventory drift")
    dependencies = sha(encode(baseline.dependency_manifest(deadline)))
    require(dependencies == doc["dependencies_sha256"], "dependency manifest drift")
    ret = {"audit": audit, "checkout": checkout, "history_sha256": sha(encode(history)),
           "tools": prep.executable_snapshot(), "retained": retained, "dependencies_sha256": dependencies}
    require(time.monotonic() < deadline, "integrity deadline exceeded")
    return ret


def verify_qualification(doc):
    receipt = Path(doc["qualification_receipt"])
    require(receipt.is_absolute() and not receipt.is_relative_to(REPO)
            and not receipt.is_relative_to("/tmp") and receipt.resolve(strict=True) == receipt,
            "Owner qualification receipt must be external")
    qualification, info = bounded_read(receipt, MIB)
    require(stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.getuid()
            and doc["qualification_sha256"] == sha(qualification),
            "Owner qualification receipt drift")
    qualified = decode(qualification)
    require(type(qualified.get("schema")) is int and qualified["schema"] == 2
            and qualified.get("execution") == doc["execution"]
            and qualified.get("containment") == doc.get("containment")
            and qualified.get("checkout") == doc["checkout"]
            and qualified.get("qualification_release_sha256") == doc["qualification_release_sha256"]
            and qualified["code"] == doc["code"] and qualified["result"] == "PASS"
            and type(qualified["outer_exit"]) is int and qualified["outer_exit"] == 0
            and type(qualified["elapsed_seconds"]) in (int, float)
            and 0 < qualified["elapsed_seconds"] <= 150
            and qualified["cases"] == [f"Q{number}" for number in range(1, 10)],
            "C2 qualification was incomplete or used different code")
    observed_path = Path(qualified["observations"])
    require(observed_path.is_absolute() and observed_path.resolve(strict=True) == observed_path,
            "invalid qualification observations path")
    data, _ = bounded_read(observed_path, MIB)
    observed = decode(data)
    cases = ["Q1", "Q2-pass", "Q2-fail", "Q3", "Q4", "Q5", "Q6-init", "Q6-launcher",
             *QUALIFICATION_DEATHS, "Q8", "Q9"]
    require(sha(data) == qualified["observations_sha256"]
            and type(observed.get("schema")) is int and observed["schema"] == 2
            and observed.get("execution") == doc["execution"]
            and observed.get("containment") == doc.get("containment")
            and observed.get("checkout") == doc["checkout"]
            and observed.get("qualification_release_sha256") == doc["qualification_release_sha256"]
            and observed["code"] == doc["code"] and observed["status"] == "Q1_TO_Q9_OBSERVATIONS"
            and [case["case"] for case in observed["cases"]] == cases
            and observed["start"] < observed["published"] <= observed["deadline"]
            and type(observed["qualification_seconds"]) is int
            and observed["qualification_seconds"] == 150
            and abs(observed["deadline"] - observed["start"] - 150) <= 1e-6,
            "independent receipt is not bound to complete qualification observations")


def release_phases(doc):
    purpose = doc["purpose"]
    require(purpose in {"fixtures", "configuration"}, "invalid guardian release")
    if purpose == "configuration":
        require(doc["phases"].keys() == {"collection"}
                and doc["phases"]["collection"].get("discover_configuration") is True,
                "configuration release must select collection-only discovery")
        return ("collection",)

    require(doc["phases"].keys() == PHASE_SECONDS.keys()
            and all(isinstance(policy.get("configuration"), dict)
                    and not policy.get("discover_configuration")
                    for policy in doc["phases"].values()),
            "real fixtures require explicit configuration pins for both phases")
    return tuple(PHASE_SECONDS)


def guardian(args, doc, baseline):
    stages = release_phases(doc)
    verify_qualification(doc)
    require(min(shutil.disk_usage(path).free for path in (REPO, Path("/tmp"), args.output))
            >= RESERVE + AGGREGATE, "insufficient preflight disk headroom")
    verify_execution(doc, args.deadline - 3, baseline)
    kernel = verified_module("containment", doc["code"])
    before = integrity(doc, args.deadline - 3, baseline)
    observer = select.poll()
    observer.register(args.fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    require(not observer.poll(0), "Owner observer lost before state allocation")
    transient = private_scratch_root("citymind-p04-c2.")
    owned = transient.stat()
    storage = Storage(transient, args.output)
    storage.sample()
    phases = run_stages(stages, lambda phase, order: run_phase(
        args, doc, baseline, kernel, phase, transient, args.output, storage, order))
    after = integrity(doc, args.deadline - 3, baseline)
    require(before == after and not observer.poll(0), "postflight integrity or observer failure")
    storage.sample()
    secure_cleanup(transient, (owned.st_dev, owned.st_ino))
    publish(args.output / "guardian.json", encode({
        "schema": 1, "release_sha256": args.release_sha256, "phases": phases,
        "endpoint_sha256": sha(encode(before)), "storage": storage.results(),
        "cleanup": "owned transient root absent",
        "state": "CONFIGURATION_CANDIDATE" if doc["purpose"] == "configuration" else "PROVISIONAL",
    }))
    require(time.monotonic() < args.deadline - 1 and not observer.poll(0),
            "guardian completion reached its deadline")
    return 0


def run_stages(stages, dispatch):
    order = None
    reports = []
    for phase in stages:
        order, report = dispatch(phase, order)
        reports.append(report)
    return reports


def fork_control(target, pass_fds):
    pid = os.fork()
    if pid != 0:
        return pid
    try:
        allowed = {0, 1, 2, *pass_fds}
        for entry in os.listdir("/proc/self/fd"):
            fd = int(entry)
            if fd not in allowed:
                try:
                    os.close(fd)
                except OSError as exc:
                    if exc.errno != errno.EBADF:
                        raise
        with open(os.devnull, "rb") as stream:
            os.dup2(stream.fileno(), 0)
        os.environ.clear()
        os.environ.update(BOOT_ENV)
        os.chdir("/")
        status = target()
    except Exception as error:
        print(f"C2 guardian failed: {error}", file=sys.stderr, flush=True)
        status = 1
    os._exit(status)

def wait_control(pid, deadline):
    while True:
        observed, status = os.waitpid(pid, os.WNOHANG)
        if observed == pid:
            return os.waitstatus_to_exitcode(status)
        if time.monotonic() >= deadline:
            raise TimeoutError("guardian wait deadline exceeded")
        time.sleep(0.01)


def start_observed_guardian(dispatch, listening, extra_fds=()):
    pid = fork_control(dispatch, (listening, *extra_fds))
    os.close(listening)
    return pid


def reap_launcher(handle, deadline):
    while True:
        receipt = os.waitid(os.P_PIDFD, handle, os.WEXITED | os.WNOHANG)
        if receipt is not None:
            return receipt.si_status if receipt.si_code == os.CLD_EXITED else -receipt.si_status
        require(time.monotonic() < deadline, "orphan launcher reap deadline exceeded")
        time.sleep(0.01)


def stop_control(pid, deadline):
    # This is an owned, unreaped direct child, so its PID cannot be reused.
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return wait_control(pid, deadline)


def publish_observer_failure(output, pin, classification, guardian_wait, phase_failure=None):
    observed = phase_failure or {}
    return publish(output / "observer-failure.json", encode({
        "schema": 1, "state": "NON_SUCCESS", "release_sha256": pin,
        "classification": observed.get("classification", classification),
        "phase": observed.get("phase"), "startup_permitted": observed.get("startup_permitted"),
        "guardian_wait": guardian_wait, "teardown": observed.get("teardown"),
        "cleanup": observed.get("cleanup", "unverified"),
        "publication": observed.get("publication"),
    }))


def observer_failure_phase(output, phases):
    for phase in phases:
        try:
            raw, _ = bounded_read(output / f"{phase}.failure.json", MIB)
        except FileNotFoundError:
            continue
        return decode(raw)
    return None


def observe(args, doc):
    global EVIDENCE_ROOT
    expected_phases = release_phases(doc)
    expected_state = "CONFIGURATION_CANDIDATE" if doc["purpose"] == "configuration" else "PROVISIONAL"
    start = getattr(args, "started", time.monotonic())
    deadline = start + 600
    args.output = Path(doc["output"])
    create_private_output(args.output)
    EVIDENCE_ROOT = args.output
    listening, heartbeat = os.pipe2(os.O_CLOEXEC)
    args.fd = listening
    args.deadline = deadline
    pid = None
    status = None
    classification = "GUARDIAN_ERROR"
    try:
        baseline = verified_module("baseline", doc["code"])
        # The guardian inherits the authenticated dispatch, output and deadline.
        # There is no CLI entry point that can replace these values.
        runner_fds = (args.runner_fd,) if hasattr(args, "runner_fd") else ()
        pid = start_observed_guardian(lambda: guardian(args, doc, baseline), listening, runner_fds)
        listening = None
        status = wait_control(pid, deadline - 3)
        pid = None
        require(status == 0 and time.monotonic() < deadline, f"guardian did not pass (exit {status})")
        result, info = bounded_read(args.output / "guardian.json", MIB)
        parsed = decode(result)
        require(parsed["state"] == expected_state and parsed["release_sha256"] == args.release_sha256
                and tuple(phase["phase"] for phase in parsed["phases"]) == expected_phases,
                "guardian terminal record does not match the observed run")
        publish(args.output / "observer.json", encode({
            "schema": 1, "guardian_wait": status, "observer_started": start, "state": expected_state,
            "guardian_observed": time.monotonic(), "deadline": deadline, "timeout": False,
            "release_sha256": args.release_sha256, "guardian_sha256": sha(result),
            "guardian_device": info.st_dev, "guardian_inode": info.st_ino,
        }))
        require(time.monotonic() < deadline, "observer publication exceeded its deadline")
    except Exception as exc:
        if isinstance(exc, TimeoutError):
            classification = "GUARDIAN_TIMEOUT"
        os.close(heartbeat)
        heartbeat = None
        if pid is not None:
            try:
                status = wait_control(pid, deadline - 1)
                pid = None
            except TimeoutError:
                try:
                    status = stop_control(pid, deadline)
                except (OSError, TimeoutError):
                    classification = "GUARDIAN_REAP_UNVERIFIED"
                pid = None
        kernel = verified_module("containment", doc["code"])
        parent = Path(doc["containment"]["cgroup_parent"])
        try:
            for phase in expected_phases:
                kernel.remove_phase_group(parent / group_name(args, phase), deadline, recover=True)
        except (OSError, RuntimeError):
            classification = "CGROUP_CLEANUP_UNVERIFIED"
        try:
            phase_failure = observer_failure_phase(args.output, expected_phases)
        except (OSError, ValueError, RuntimeError):
            phase_failure = None
        publish_observer_failure(args.output, args.release_sha256, classification, status, phase_failure)
        raise
    finally:
        if heartbeat is not None:
            os.close(heartbeat)
        if listening is not None:
            os.close(listening)
    return 0


QUALIFICATION_DEATHS = ("Q7-guard-before", "Q7-guardian", "Q7-observer-before", "Q7-observer")


def qualification_death(args, doc, baseline, kernel, state, output, case, end):
    observation = output / case
    create_private_output(observation)
    read_end, write_end = os.pipe2(os.O_CLOEXEC)
    control, probe = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    victim = None
    guardian_wait = None
    handles = []
    observer_is_victim = case.startswith("Q7-observer")
    child_args = argparse.Namespace(**vars(args))
    child_args.fd = read_end
    child_args.deadline = end

    def dispatch():
        run_phase(child_args, doc, baseline, kernel, "execution", state, output,
                  Storage(state, output), None, case=case, arm=probe)
        return 0

    def observed_dispatch():
        guardian_pid = start_observed_guardian(dispatch, read_end, (probe.fileno(), args.runner_fd))
        probe.close()
        return wait_control(guardian_pid, end)

    try:
        if observer_is_victim:
            victim = fork_control(observed_dispatch, (read_end, write_end, probe.fileno(), args.runner_fd))
            os.close(read_end)
            read_end = None
            os.close(write_end)
            write_end = None
        else:
            victim = start_observed_guardian(dispatch, read_end, (probe.fileno(), args.runner_fd))
            read_end = None
        probe.close()
        control.settimeout(max(0.001, end - time.monotonic()))
        armed, handles = receive_death_probe(control)
        permitted = not case.endswith("-before")
        require(armed["startup_permitted"] is permitted, "death probe armed in wrong permit state")
        guardian_pid = armed["members"][2]
        status = kernel.status(f"/proc/{guardian_pid}/status")
        require(not pidfd_dead(handles[2]) and (
            (observer_is_victim and int(status["PPid"]) == victim)
            or (not observer_is_victim and guardian_pid == victim)),
            "death probe guardian does not belong to selected observer")
        os.kill(victim, signal.SIGKILL)
        victim_wait = wait_control(victim, end)
        victim = None
        require(victim_wait == -signal.SIGKILL, "missing death probe wait")
        guardian_wait = reap_launcher(handles[2], end) if observer_is_victim else victim_wait
        require(guardian_wait != 0, "guardian reported success after supervisor death")
        while not all(pidfd_dead(fd) for fd in handles):
            require(time.monotonic() < end, "processes survived injected supervisor death")
            time.sleep(0.01)
        if observer_is_victim:
            record = observer_failure_phase(output, (case,))
            require(record is not None and record["classification"] == "OBSERVER_LOST"
                    and record["startup_permitted"] is permitted and verified_abort(record),
                    "missing production observer-loss teardown receipt")
        else:
            # The qualification controller adopts the orphan launcher.
            launcher_exit = reap_launcher(handles[1], end)
            require(launcher_exit != 0, "orphan launcher unexpectedly succeeded")
            group_path = Path(doc["containment"]["cgroup_parent"]) / group_name(args, case)
            kernel.remove_phase_group(group_path, end, recover=True)
            record = {"phase": "execution", "classification": "GUARDIAN_KILLED",
                      "startup_permitted": permitted, "cleanup": "retained", "publication": None,
                      "teardown": {"init_terminated": True, "launcher_reaped": True,
                                   "launcher_exit": launcher_exit,
                                   "cgroup_removed": True,
                                   "descendants_terminated": True if permitted else None}}
        evidence = publish_observer_failure(observation, args.release_sha256,
                                            record["classification"], guardian_wait, record)
        return {"case": case, "victim_wait": victim_wait, "guardian_wait": guardian_wait,
                "terminated_handles": len(handles), "failure": record, "observer": evidence}
    except Exception:
        if not (observation / "observer-failure.json").exists():
            publish_observer_failure(observation, args.release_sha256, "DEATH_PROBE_UNVERIFIED",
                                     guardian_wait)
        raise
    finally:
        control.close()
        probe.close()
        if read_end is not None:
            os.close(read_end)
        if write_end is not None:
            os.close(write_end)
        for fd in handles:
            os.close(fd)
        if victim is not None:
            stop_control(victim, args.deadline)
        group_path = Path(doc["containment"]["cgroup_parent"]) / group_name(args, case)
        kernel.remove_phase_group(group_path, args.deadline, recover=True)


def verified_abort(record):
    teardown = record["teardown"]
    return (teardown.get("init_terminated") is True and teardown.get("launcher_reaped") is True
            and teardown.get("cgroup_removed") is True
            and type(teardown.get("launcher_exit")) is int and teardown["launcher_exit"] != 0
            and teardown.get("descendants_terminated") is not False
            and set(record["publication"] or {}) == {"stdout", "stderr", "network.log"}
            and all(value is not None for value in record["publication"].values()))


def qualification_deadline(args, doc, baseline, kernel, state, output, case):
    dispatches = []
    accepted = []
    limit = min(args.deadline, time.monotonic() + 10)
    child_args = argparse.Namespace(**vars(args))
    child_args.deadline = limit

    def dispatch(phase, order):
        dispatches.append(phase)
        if case == "Q3" and phase == "execution":
            publish(output / "Q3-forbidden-execution.json", encode({"phase": phase}))
            raise RuntimeError("Q3 execution reached after blocked collection")
        name = "Q4-collection" if case == "Q4" and phase == "collection" else case
        result = run_phase(child_args, doc, baseline, kernel, phase, state, output,
                           Storage(state, output), order, case=name,
                           synthetic_configuration=accepted[0]["configuration"] if accepted else None)
        accepted.append(result)
        return result.get("order"), result

    try:
        run_stages(("collection", "execution"), dispatch)
    except PhaseFailure as failure:
        expected = ["collection"] if case == "Q3" else ["collection", "execution"]
        require(failure.classification == f"{expected[-1].upper()}_TIMEOUT"
                and dispatches == expected and len(accepted) == len(expected) - 1
                and failure.record is not None and failure.record["startup_permitted"]
                and verified_abort(failure.record)
                and failure.record["collection_started"] is (case == "Q3")
                and failure.record["execution_started"] is (case == "Q4")
                and not (output / "Q3-forbidden-execution.json").exists(),
                "qualification deadline did not prove the production phase gate")
        return {"case": case, "dispatches": dispatches, "accepted": accepted,
                "failure": failure.record, "forbidden_execution": False}
    raise RuntimeError("qualification deadline unexpectedly succeeded")


def qualify(args, doc, baseline):
    global EVIDENCE_ROOT
    require(doc["purpose"] == "qualification" and doc["qualification_seconds"] == 150
            and os.getuid() == os.getgid() == 1000, "Owner synthetic qualification release required")
    start = args.started
    args.deadline = start + doc["qualification_seconds"]
    output = Path(doc["output"])
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
            and not output.is_relative_to("/workspaces/citymind-reports"), "invalid qualification destination")
    require(min(shutil.disk_usage(path).free for path in (REPO, Path("/tmp"), output.parent))
            >= RESERVE + AGGREGATE, "insufficient synthetic preflight disk headroom")
    execution = verify_execution(doc, args.deadline - 3, baseline)
    kernel = verified_module("containment", doc["code"])
    prior = baseline.checked_module(baseline.PREPARATION, baseline.PREPARATION_SHA, "prior_integrity")
    prior.executable_snapshot()
    require(time.monotonic() < args.deadline - 3, "qualification pre-dispatch deadline exceeded")
    create_private_output(output)
    EVIDENCE_ROOT = output
    state = private_scratch_root("citymind-p04-c2-qualification.")
    owned = state.stat()
    kernel.prctl(36, 1)  # Reap a launcher orphaned by intentional guardian death.
    args.fd, writer = os.pipe2(os.O_CLOEXEC)
    cases = []
    def record(case, phase_args=args):
        cases.append(run_phase(phase_args, doc, baseline, kernel, "execution", state, output,
                               Storage(state, output), None, case=case))

    def pair(first, second, seconds):
        end = min(args.deadline, time.monotonic() + seconds)
        first_args = argparse.Namespace(**vars(args))
        first_args.deadline = min(end, time.monotonic() + seconds / 2)
        record(first, first_args)
        second_args = argparse.Namespace(**vars(args))
        second_args.deadline = end
        record(second, second_args)

    try:
        record("Q1")
        pair("Q2-pass", "Q2-fail", 12)
        for case in ("Q3", "Q4"):
            cases.append(qualification_deadline(args, doc, baseline, kernel, state, output, case))
        record("Q5")
        pair("Q6-init", "Q6-launcher", 16)
        death_deadline = min(args.deadline - 1, time.monotonic() + 18)
        for index, case in enumerate(QUALIFICATION_DEATHS):
            end = death_deadline - 4 * (len(QUALIFICATION_DEATHS) - index - 1)
            cases.append(qualification_death(args, doc, baseline, kernel, state, output, case, end))
        record("Q8")
        record("Q9")
        # The independent Owner observer still binds this output and the
        # actual outer wait before authorizing a collector or fixture run.
        secure_cleanup(state, (owned.st_dev, owned.st_ino))
        publish(output / "qualification-observations.json", encode({
            "schema": 2, "code": doc["code"], "execution": execution, "checkout": doc["checkout"],
            "containment": doc["containment"],
            "qualification_release_sha256": args.release_sha256, "cases": cases,
            "status": "Q1_TO_Q9_OBSERVATIONS",
            "start": start, "deadline": args.deadline, "published": time.monotonic(),
            "qualification_seconds": doc["qualification_seconds"],
        }))
        require(time.monotonic() < args.deadline, "synthetic qualification time exceeded")
    finally:
        os.close(writer)
        os.close(args.fd)
    return 0


def main():
    started = globals().get("OWNER_STARTED", time.monotonic())
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", required=True, type=Path)
    parser.add_argument("--release-sha256", required=True)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("observe")
    commands.add_parser("qualify")
    child = commands.add_parser("init", help=argparse.SUPPRESS)
    child.add_argument("--fd", required=True, type=int)
    child.add_argument("--deadline", required=True, type=float)
    for name in ("root", "scratch", "control"):
        child.add_argument(f"--{name}", type=Path, required=True)
    child.add_argument("--probe-directory", type=Path)
    child.add_argument("--parent", required=True)
    child.add_argument("--phase", choices=PHASE_SECONDS, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "init":
            require(os.getpid() == 1, "namespace init invoked outside PID namespace")
            # The outer guardian already authenticated this release before
            # launching init. The inner read uses mapped uid 0.
        doc = release(args.release, args.release_sha256)
        require("containment" in doc, "missing authorized bounded scratch containment")
        expected_purpose = {"observe": {"configuration", "fixtures"}, "qualify": {"qualification"}}
        if args.action == "init":
            baseline, kernel = boot(doc["code"])
            return init(args, doc, baseline, kernel)
        require(doc["purpose"] in expected_purpose[args.action] and os.getuid() == os.getgid() == 1000,
                "release purpose or Owner identity does not authorize dispatch")
        parent = Path(doc["containment"]["cgroup_parent"])
        require(parent.resolve(strict=True) == parent and parent.stat().st_uid == os.getuid()
                and not parent.stat().st_mode & 0o022 and os.access(parent, os.W_OK)
                and {"memory", "pids"} <= set((parent / "cgroup.subtree_control").read_text().split()),
                "approved writable cgroup v2 delegation is unavailable")
        args.started = started
        runner = globals().get("OWNER_RUNNER_BYTES")
        require(isinstance(runner, bytes) and sha(runner) == doc["code"]["runner.py"],
                "the executing runner was not loaded from an Owner-pinned byte snapshot")
        args.runner_fd = sealed_source("citymind-namespace-runner", runner)
        try:
            if args.action == "observe":
                return observe(args, doc)
            baseline = verified_module("baseline", doc["code"])
            return qualify(args, doc, baseline)
        finally:
            os.close(args.runner_fd)
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        print(f"C2 {args.action} failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
