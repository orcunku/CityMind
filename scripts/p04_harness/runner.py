#!/usr/bin/env python3
"""C2 hermetic fixture runner: Owner observer, host guardian and namespace init."""

import argparse
from array import array
import errno
import hashlib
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
SYS_PYTHON = "/usr/bin/python3"
BOOT_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
STATE = Path("/tmp/citymind-i1-state.hermetic")
FIXTURE = "tests/evidence/test_evidence.py"
MIB = 1024**2
RESERVE = 3 * 1024**3
AGGREGATE = 64 * MIB
PER_FILE = 8 * MIB
INTERVAL = 0.2
PHASE_SECONDS = {"collection": 60, "execution": 300}
RELEASE_LIMIT = 4 * MIB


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


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def bounded_read(path, maximum):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        first = os.fstat(stream.fileno())
        require(stat.S_ISREG(first.st_mode) and first.st_nlink == 1 and first.st_size <= maximum,
                f"unsafe bounded input: {path}")
        raw = stream.read(maximum + 1)
        last = os.fstat(stream.fileno())
        require(len(raw) == first.st_size == last.st_size
                and first.st_mtime_ns == last.st_mtime_ns and first.st_ctime_ns == last.st_ctime_ns,
                f"input drift: {path}")
        return raw, last


def boot(code):
    modules = {}
    for name in ("baseline", "containment"):
        path = HERE / f"{name}.py"
        raw, _ = bounded_read(path, MIB)
        require(sha(raw) == code[path.name], f"code digest mismatch: {path.name}")
        module = types.ModuleType(name)
        exec(compile(raw, path, "exec"), module.__dict__)
        modules[name] = module
    return modules["baseline"], modules["containment"]


def release(path, pin):
    raw, metadata = bounded_read(path, RELEASE_LIMIT)
    require(path.is_absolute() and not path.is_relative_to(REPO) and not path.is_relative_to("/tmp")
            and path.resolve(strict=True) == path and stat.S_IMODE(metadata.st_mode) == 0o600
            and metadata.st_uid == os.getuid() and sha(raw) == pin, "invalid external release input")
    doc = decode(raw)
    require(doc["schema"] == 1 and time.time() < doc["expires_unix"], "release invalid or expired")
    for name in ("runner.py", "evidence_plugin.py", "synthetic.py", "test_contract.py"):
        require(sha(bounded_read(HERE / name, MIB)[0]) == doc["code"][name], f"code drift: {name}")
    return doc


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
                                              decode(args.parent), REPO, args.control)
    kernel.offline(REPO, baseline.PYTHON, decode(args.parent)["net"])
    channel.send(encode({"namespaces": boundary, "scratch_mount": mount_id}))
    require(channel.recv(16) == b"START", "guardian lost before permit")
    kernel.prctl(4, 0)  # Prevent worker access to PID 1's control descriptors.
    argv, variables = workload(baseline, args.phase)
    if doc["purpose"] == "qualification":
        case = decode(Path("/phase-control.json").read_bytes())["synthetic"]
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


def process_members(init_pid, deadline):
    pending, visited = [init_pid], set()
    while pending:
        pid = pending.pop()
        if pid in visited:
            continue
        require(len(visited) < 1024 and time.monotonic() < deadline, "process inventory limit")
        visited.add(pid)
        try:
            threads = list(Path(f"/proc/{pid}/task").iterdir())
        except FileNotFoundError:
            continue
        require(len(threads) <= 1024, "thread inventory limit")
        yield pid
        for thread in threads:
            try:
                pending.extend(map(int, (thread / "children").read_text().split()))
            except FileNotFoundError:
                continue


class Storage:
    def __init__(self, state, output):
        self.state = state
        self.output = output
        self.device = state.stat().st_dev
        self.peak = [0, 0]
        self.minimum_free = None
        self.max_gap = 0
        self.last = None

    def sample(self, *, init_pid=None, scratch_mount=None):
        now = time.monotonic()
        if self.last is not None:
            self.max_gap = max(self.max_gap, now - self.last)
        self.last = now
        entries = {}

        def add(st):
            if stat.S_ISREG(st.st_mode):
                require(st.st_size <= PER_FILE, "artifact exceeds per-file limit")
            entries[(st.st_dev, st.st_ino)] = (st.st_size, st.st_blocks * 512)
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

        # A regular deleted inode is attributable only to this phase's
        # verified scratch mount. PID 1 holds no worker allocations.
        deleted = set()
        if init_pid is not None:
            for pid in process_members(init_pid, now + INTERVAL):
                if pid == init_pid:
                    continue
                try:
                    with os.scandir(f"/proc/{pid}/fd") as files:
                        for count, fd in enumerate(files):
                            require(count < 4096 and time.monotonic() - now < INTERVAL,
                                    "descriptor inventory limit")
                            try:
                                st = fd.stat()
                                if stat.S_ISREG(st.st_mode) and st.st_nlink == 0:
                                    info = Path(f"/proc/{pid}/fdinfo/{fd.name}").read_text()
                                    ids = [row for row in info.splitlines() if row.startswith("mnt_id:")]
                                    require(ids == [f"mnt_id:\t{scratch_mount}"] and st.st_dev == self.device,
                                            "unattributed deleted open file")
                                    require(fd.stat() == st, "deleted open descriptor changed during sampling")
                                    add(st)
                                    deleted.add((st.st_dev, st.st_ino))
                            except FileNotFoundError:
                                continue
                except FileNotFoundError:
                    continue
        usage = [sum(row[index] for row in entries.values()) for index in (0, 1)]
        self.peak = [max(old, current) for old, current in zip(self.peak, usage, strict=True)]
        require(max(usage) <= AGGREGATE, "aggregate transient storage limit")
        free = min(shutil.disk_usage(path).free for path in (REPO, self.state, self.output))
        self.minimum_free = free if self.minimum_free is None else min(free, self.minimum_free)
        require(free >= RESERVE, "filesystem reserve breached")
        return sum(entries[key][0] for key in deleted)

    def results(self):
        return {"logical_peak": self.peak[0], "allocated_peak": self.peak[1],
                "minimum_free": self.minimum_free, "max_sampling_gap": self.max_gap}


def received_identity(channel):
    data, messages, flags, _ = channel.recvmsg(8192, socket.CMSG_SPACE(12))
    require(data and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            and len(messages) == 1 and messages[0][:2] == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS),
            "missing kernel namespace-init credentials")
    creds = array("i")
    creds.frombytes(messages[0][2])
    require(len(creds) == 3 and tuple(creds[1:]) == (1000, 1000), "unexpected init credentials")
    return creds[0], decode(data)


def pidfd_dead(fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    return bool(poll.poll(0))


def publish(path, raw):
    require(len(raw) <= PER_FILE, "output artifact is too large")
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
        return {"name": path.name, "sha256": sha(content), "device": info.st_dev, "inode": info.st_ino}
    finally:
        os.close(directory)


def ledger(path, approved, phase, order):
    raw, _ = bounded_read(path, MIB)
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


def capture_network_evidence(scratch):
    raw, _ = bounded_read(scratch / "network.log", MIB)
    require(raw, "offline preflight evidence is empty")
    return raw


def run_phase(args, doc, baseline, kernel, phase, scratch_root, output, storage, order, case=None):
    start = time.monotonic()
    case_seconds = 4 if case in {"Q3", "Q4"} else 12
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
    if case:
        content = {"synthetic": case}
    else:
        content = {**doc["phases"][phase], "phase": phase, "order": order,
                   "file": str(REPO / FIXTURE), "canonical_file": FIXTURE,
                   "inventory": doc["inventory"], "ledger": str(STATE / "ledger.json")}
    control_bytes = encode(content)
    control.write_bytes(control_bytes)
    control_identity = baseline.identity(control.lstat())
    parent = kernel.namespace_identifiers()
    stdout = bytearray()
    stderr = bytearray()
    ready = terminal = init_pid = init_fd = scratch_mount = None
    network = None
    caused_death = None
    descendants = {}
    observed_deleted_open = False
    guardian, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with guardian, child, selectors.DefaultSelector() as streams:
        guardian.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        argv = ["/usr/bin/unshare", "--user", "--map-root-user", "--pid", "--net", "--mount",
                "--fork", "--kill-child=SIGKILL", "--", SYS_PYTHON, "-ISB", __file__,
                "--release", str(args.release), "--release-sha256", args.release_sha256, "init",
                "--root", str(root), "--scratch", str(scratch), "--control", str(control),
                "--parent", encode(parent).decode(), "--phase", phase, "--deadline",
                str(min(deadline + 1, args.deadline - 2) if case in {"Q3", "Q4"} else deadline),
                "--fd", str(child.fileno())]
        launcher = subprocess.Popen(argv, env=BOOT_ENV, cwd="/", stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    pass_fds=(child.fileno(),))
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
                if now >= deadline and caused_death is None and case in {"Q3", "Q4"}:
                    require(init_fd is not None, "synthetic phase timed out before permit")
                    caused_death = "deadline"
                    if not pidfd_dead(init_fd):
                        try:
                            signal.pidfd_send_signal(init_fd, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    deadline = min(now + 2, args.deadline - 1)
                require(now < deadline, f"{phase} deadline exceeded")
                if case and init_pid is not None:
                    if case == "Q8" and (scratch / "deleted-open").is_file():
                        deleted = storage.sample(init_pid=init_pid, scratch_mount=scratch_mount)
                        observed_deleted_open |= deleted >= MIB
                    if (scratch / "descendant-ready").is_file() and not descendants:
                        for member in process_members(init_pid, now + INTERVAL):
                            if member != init_pid:
                                try:
                                    descendants[member] = os.pidfd_open(member)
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
                            publish(output / f"{case}.armed.json", encode({
                                "guardian": os.getpid(), "init": init_pid,
                                "launcher": launcher.pid, "descendants": list(descendants),
                            }))
                if now >= next_sample:
                    require(now - next_sample < INTERVAL, "missed storage sampling observation")
                    storage.sample(init_pid=init_pid, scratch_mount=scratch_mount)
                    next_sample += INTERVAL
                for event, _ in streams.select(max(0, min(deadline, next_sample) - time.monotonic())):
                    target = event.data
                    if target == "observer":
                        if ((case == "Q7-observer-before" and ready is not None)
                                or (case == "Q7-observer" and descendants)):
                            guardian.shutdown(socket.SHUT_WR)
                            streams.unregister(args.fd)
                            caused_death = "observer"
                            continue
                        raise RuntimeError("Owner observer lost")
                    if target == "control":
                        if not guardian.recv(1, socket.MSG_PEEK):
                            streams.unregister(guardian)
                            continue
                        pid, value = received_identity(guardian)
                        if init_pid is None:
                            require(value.keys() == {"namespaces", "scratch_mount"}, "invalid init handshake")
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
                            init_pid = pid
                            storage.sample(init_pid=init_pid, scratch_mount=scratch_mount)
                            require(time.monotonic() < deadline and not pidfd_dead(init_fd),
                                    "init unavailable before permit")
                            network = capture_network_evidence(scratch)
                            if case in {"Q7-guard-before", "Q7-observer-before"}:
                                publish(output / f"{case}.armed.json", encode({
                                    "guardian": os.getpid(), "init": init_pid,
                                    "launcher": launcher.pid, "descendants": [],
                                }))
                            else:
                                guardian.send(b"START")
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
            launcher_status = launcher.wait(timeout=max(0, deadline - time.monotonic()))
            require(init_fd is not None and pidfd_dead(init_fd), "namespace teardown unverified")
            require(time.monotonic() < deadline, "teardown completed outside the phase deadline")
            require(all(pidfd_dead(fd) for fd in descendants.values()), "namespace descendant survived teardown")
        finally:
            guardian.close()
            try:
                if init_fd is not None and not pidfd_dead(init_fd):
                    try:
                        signal.pidfd_send_signal(init_fd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                if launcher.poll() is None:
                    launcher.kill()  # The unreaped direct child's PID cannot be recycled.
                    launcher.wait(timeout=max(0, min(2, args.deadline - time.monotonic())))
                if init_fd is not None:
                    poll = select.poll()
                    poll.register(init_fd, select.POLLIN)
                    require(poll.poll(max(0, int(min(2, args.deadline - time.monotonic()) * 1000))),
                            "init pidfd teardown could not be observed")
            finally:
                if init_fd is not None:
                    os.close(init_fd)
                for fd in descendants.values():
                    os.close(fd)
                launcher.stdout.close()
                launcher.stderr.close()
                for suffix, raw in (("stdout", stdout), ("stderr", stderr)):
                    publish(output / f"{case or phase}.{suffix}", raw[:MIB])
    if case:
        payload, info = bounded_read(control, MIB)
        require(payload == control_bytes and baseline.identity(info) == control_identity,
                "synthetic protected sentinel changed")
        if case in {"Q1", "Q2-pass", "Q5", "Q8", "Q9"}:
            require(launcher_status == 0 and terminal == {"pytest_exit": 0}, "synthetic success case failed")
        if case == "Q2-fail":
            require(launcher_status == 1 and terminal == {"pytest_exit": 7}, "lost intentional exit 7")
        if case in {"Q3", "Q4", "Q6-init", "Q6-launcher", "Q7-observer", "Q7-observer-before"}:
            require(launcher_status != 0 and terminal is None and caused_death is not None,
                    "synthetic failure case appeared successful")
        if case == "Q8":
            require(observed_deleted_open, "deleted-open synthetic allocation was not sampled")
        if case in {"Q2-pass", "Q2-fail", "Q5"}:
            require(descendants, "synthetic descendants were not observed before teardown")
        require(network is not None, "missing pre-permit network evidence")
        network_artifact = publish(output / f"{case}.network.log", network)
        return {"case": case, "launcher_exit": launcher_status, "worker": terminal,
                "network": network_artifact,
                "cause": caused_death, "descendants_observed": len(descendants), "boundary": ready,
                "start": start, "phase_deadline": phase_deadline, "finish": time.monotonic(),
                "storage": storage.results()}
    require(launcher_status == 0 and terminal == {"pytest_exit": 0},
            f"{phase} did not exit cleanly (launcher={launcher_status}, init={terminal})")
    raw, observed = ledger(private_state / "ledger.json", content, phase, order)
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
                      "pytest_exit": terminal["pytest_exit"], "artifacts": artifacts}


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
    require(qualified["code"] == doc["code"] and qualified["result"] == "PASS"
            and qualified["outer_exit"] == 0 and 0 < qualified["elapsed_seconds"] <= 150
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


def guardian(args, doc, baseline, kernel):
    stages = release_phases(doc)
    verify_qualification(doc)
    require(min(shutil.disk_usage(path).free for path in (REPO, Path("/tmp"), args.output))
            >= RESERVE + AGGREGATE, "insufficient preflight disk headroom")
    before = integrity(doc, args.deadline - 3, baseline)
    observer = select.poll()
    observer.register(args.fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    require(not observer.poll(0), "Owner observer lost before state allocation")
    transient = Path(tempfile.mkdtemp(prefix="citymind-p04-c2.", dir="/tmp"))
    owned = transient.stat()
    storage = Storage(transient, args.output)
    storage.sample()
    order = None
    phases = []
    for phase in stages:
        order, report = run_phase(args, doc, baseline, kernel, phase, transient, args.output, storage, order)
        phases.append(report)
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


def observe(args, doc):
    require(doc["purpose"] in {"fixtures", "configuration"}, "invalid observer release")
    candidate = doc["purpose"] == "configuration"
    expected_state = "CONFIGURATION_CANDIDATE" if candidate else "PROVISIONAL"
    expected_phases = ["collection"] if candidate else list(PHASE_SECONDS)
    start = time.monotonic()
    deadline = start + 600
    args.output = Path(doc["output"])
    require(args.output.is_absolute() and args.output.parent.resolve(strict=True) == args.output.parent
            and not args.output.is_relative_to("/workspaces/citymind-reports"), "invalid report destination")
    args.output.mkdir(mode=0o700)
    require(not os.listxattr(args.output) and stat.S_IMODE(args.output.stat().st_mode) == 0o700,
            "report destination inherited unexpected permissions")
    listening, heartbeat = os.pipe2(os.O_CLOEXEC)
    process = None
    try:
        command = [SYS_PYTHON, "-ISB", __file__, "--release", str(args.release),
                   "--release-sha256", args.release_sha256, "guardian",
                   "--fd", str(listening), "--deadline", str(deadline), "--output", str(args.output)]
        process = subprocess.Popen(command, env=BOOT_ENV, cwd="/", pass_fds=(listening,),
                                   stdin=subprocess.DEVNULL)
        os.close(listening)
        listening = None
        status = process.wait(timeout=max(0, deadline - time.monotonic() - 3))
        require(status == 0 and time.monotonic() < deadline, f"guardian did not pass (exit {status})")
        result, info = bounded_read(args.output / "guardian.json", MIB)
        parsed = decode(result)
        require(parsed["state"] == expected_state and parsed["release_sha256"] == args.release_sha256
                and [phase["phase"] for phase in parsed["phases"]] == expected_phases,
                "guardian terminal record does not match the observed run")
        publish(args.output / "observer.json", encode({
            "schema": 1, "guardian_wait": status, "observer_started": start, "state": expected_state,
            "guardian_observed": time.monotonic(), "deadline": deadline, "timeout": False,
            "release_sha256": args.release_sha256, "guardian_sha256": sha(result),
            "guardian_device": info.st_dev, "guardian_inode": info.st_ino,
        }))
        require(time.monotonic() < deadline, "observer publication exceeded its deadline")
    finally:
        os.close(heartbeat)
        if listening is not None:
            os.close(listening)
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=max(0, deadline - time.monotonic()))
    return 0


QUALIFICATION_DEATHS = ("Q7-guard-before", "Q7-guardian", "Q7-observer-before", "Q7-observer")


def qualification_death(args, state, output, case):
    # The qualification controller survives either injected death. When
    # simulating observer loss, kill the sole writer process of the liveness pipe.
    end = min(args.deadline - 1, time.monotonic() + 10)
    read_end, write_end = os.pipe2(os.O_CLOEXEC)
    guardian = holder = None
    tracked = []
    try:
        if case.startswith("Q7-observer"):
            holder = subprocess.Popen(
                [SYS_PYTHON, "-ISB", "-c", "import time; time.sleep(20)"], env=BOOT_ENV,
                cwd="/", stdin=subprocess.DEVNULL, pass_fds=(write_end,),
            )
            os.close(write_end)
            write_end = None
        command = [SYS_PYTHON, "-ISB", __file__, "--release", str(args.release),
                   "--release-sha256", args.release_sha256, "qualification-child",
                   "--fd", str(read_end), "--deadline", str(end), "--case", case,
                   "--state", str(state), "--output", str(output)]
        guardian = subprocess.Popen(command, env=BOOT_ENV, cwd="/", pass_fds=(read_end,),
                                    stdin=subprocess.DEVNULL)
        arm_file = output / f"{case}.armed.json"
        while not arm_file.exists():
            require(time.monotonic() < end and guardian.poll() is None, "death test did not arm")
            time.sleep(0.02)
        armed = decode(bounded_read(arm_file, MIB)[0])
        require(armed["guardian"] == guardian.pid, "death test guardian identity drift")
        for pid in (armed["init"], armed["launcher"], *armed["descendants"]):
            tracked.append(os.pidfd_open(pid))
        victim = holder if holder is not None else guardian
        victim.kill()
        require(victim.wait(timeout=max(0, end - time.monotonic())) == -signal.SIGKILL,
                "actual SIGKILL wait not observed")
        if holder is not None:
            require(guardian.wait(timeout=max(0, end - time.monotonic())) == 0,
                    "guardian could not observe the injected observer death")
        while not all(pidfd_dead(fd) for fd in tracked):
            require(time.monotonic() < end, "processes survived injected supervisor death")
            time.sleep(0.02)
        launcher_exit = None
        if holder is None:
            observed, wait_status = os.waitpid(armed["launcher"], os.WNOHANG)
            require(observed == armed["launcher"], "orphan launcher was not reaped")
            launcher_exit = os.waitstatus_to_exitcode(wait_status)
            require(launcher_exit != 0, "orphan launcher unexpectedly succeeded")
        return {"case": case, "victim_wait": victim.returncode, "launcher_wait": launcher_exit,
                "guardian_wait": guardian.returncode, "terminated_handles": len(tracked)}
    finally:
        os.close(read_end)
        if write_end is not None:
            os.close(write_end)
        for fd in tracked:
            os.close(fd)
        for process in (holder, guardian):
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=max(0, args.deadline - time.monotonic()))


def qualify(args, doc, baseline, kernel):
    require(doc["purpose"] == "qualification" and doc["qualification_seconds"] == 150
            and os.getuid() == os.getgid() == 1000, "Owner synthetic qualification release required")
    start = time.monotonic()
    args.deadline = start + doc["qualification_seconds"]
    output = Path(doc["output"])
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
            and not output.is_relative_to("/workspaces/citymind-reports"), "invalid qualification destination")
    require(min(shutil.disk_usage(path).free for path in (REPO, Path("/tmp"), output.parent))
            >= RESERVE + AGGREGATE, "insufficient synthetic preflight disk headroom")
    prior = baseline.checked_module(baseline.PREPARATION, baseline.PREPARATION_SHA, "prior_integrity")
    prior.executable_snapshot()
    output.mkdir(mode=0o700)
    require(not os.listxattr(output) and stat.S_IMODE(output.stat().st_mode) == 0o700,
            "unsafe qualification output")
    state = Path(tempfile.mkdtemp(prefix="citymind-p04-c2-qualification.", dir="/tmp"))
    owned = state.stat()
    kernel.prctl(36, 1)  # Reap a launcher orphaned by intentional guardian death.
    args.fd, writer = os.pipe2(os.O_CLOEXEC)
    cases = []
    try:
        for case in ("Q1", "Q2-pass", "Q2-fail", "Q3", "Q4", "Q5", "Q6-init", "Q6-launcher"):
            phase = "collection" if case == "Q3" else "execution"
            cases.append(run_phase(args, doc, baseline, kernel, phase, state, output,
                                   Storage(state, output), None, case=case))
        for case in QUALIFICATION_DEATHS:
            cases.append(qualification_death(args, state, output, case))
        for case in ("Q8", "Q9"):
            cases.append(run_phase(args, doc, baseline, kernel, "execution", state, output,
                                   Storage(state, output), None, case=case))
        # The independent Owner observer still binds this output and the
        # actual outer wait before authorizing a collector or fixture run.
        secure_cleanup(state, (owned.st_dev, owned.st_ino))
        publish(output / "qualification-observations.json", encode({
            "schema": 1, "code": doc["code"], "cases": cases, "status": "Q1_TO_Q9_OBSERVATIONS",
            "start": start, "deadline": args.deadline, "published": time.monotonic(),
            "qualification_seconds": doc["qualification_seconds"],
        }))
        require(time.monotonic() < args.deadline, "synthetic qualification time exceeded")
    finally:
        os.close(writer)
        os.close(args.fd)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", required=True, type=Path)
    parser.add_argument("--release-sha256", required=True)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("observe")
    commands.add_parser("qualify")
    cases = commands.add_parser("qualification-child", help=argparse.SUPPRESS)
    cases.add_argument("--fd", required=True, type=int)
    cases.add_argument("--case", required=True, choices=QUALIFICATION_DEATHS)
    cases.add_argument("--deadline", required=True, type=float)
    cases.add_argument("--state", required=True, type=Path)
    cases.add_argument("--output", required=True, type=Path)
    for mode in ("guardian", "init"):
        child = commands.add_parser(mode, help=argparse.SUPPRESS)
        child.add_argument("--fd", required=True, type=int)
        child.add_argument("--deadline", required=True, type=float)
        if mode == "guardian":
            child.add_argument("--output", required=True, type=Path)
        else:
            for name in ("root", "scratch", "control"):
                child.add_argument(f"--{name}", type=Path, required=True)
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
        if args.action == "observe":
            require(os.getuid() == os.getgid() == 1000, "unexpected Owner identity")
            return observe(args, doc)
        baseline, kernel = boot(doc["code"])
        if args.action == "qualify":
            return qualify(args, doc, baseline, kernel)
        if args.action == "qualification-child":
            require(doc["purpose"] == "qualification", "incorrect qualification child release")
            result = run_phase(args, doc, baseline, kernel, "execution", args.state, args.output,
                               Storage(args.state, args.output), None, case=args.case)
            publish(args.output / f"{args.case}.result.json", encode(result))
            return 0
        if args.action == "guardian":
            return guardian(args, doc, baseline, kernel)
        return init(args, doc, baseline, kernel)
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        print(f"C2 {args.action} failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
