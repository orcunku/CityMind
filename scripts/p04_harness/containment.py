"""Linux namespace init support. Call only inside a verified fresh boundary."""

import ctypes
import errno
import hashlib
import os
from pathlib import Path
import resource
import shutil
import stat
import subprocess
import time

LIBC = ctypes.CDLL(None, use_errno=True)
MS_RDONLY = 1
MS_NOSUID = 2
MS_NODEV = 4
MS_NOEXEC = 8
MS_REMOUNT = 32
MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18
MNT_DETACH = 2
LIMIT = 8 * 1024**2
SCRATCH_BYTES = 48 * 1024**2
SCRATCH_INODES = 4096
MEMORY_BYTES = 2 * 1024**3
PIDS = 256
CGROUP_ROOT = Path("/sys/fs/cgroup")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def checked(result):
    if result != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def mount(source, target, kind=None, flags=0, options=None):
    encode = lambda value: None if value is None else os.fsencode(value)
    checked(LIBC.mount(encode(source), encode(target), encode(kind),
                       ctypes.c_ulong(flags), encode(options)))


def prctl(option, value=0):
    checked(LIBC.prctl(option, ctypes.c_ulong(value), 0, 0, 0))


def bind(source, target, flags):
    mount(source, target, flags=MS_BIND)
    mount(None, target, flags=MS_BIND | MS_REMOUNT | MS_NOSUID | flags)


INIT = Path("/usr/sbin/docker-init")
INIT_SHA256 = "47616ee7626d6875aa526f142ce3fdd468c199444eee7847bce91821b500e92a"


def locked_init(mounts):
    """Admit only the known read-only Codespaces file below private /usr."""
    children = [row for line in mounts if (row := line.split(" - ", 1)[0].split())[4].startswith("/usr/")]
    if not children:
        return False
    require(len(children) == 1 and len(children[0]) == 6
            and children[0][3:5] == ["/usr/libexec/docker/docker-init", str(INIT)]
            and "ro" in set(children[0][5].split(",")),
            "unexpected /usr submount")
    return True


def bind_usr(target, expected, source_ids):
    # A nonrecursive bind cannot detach locked mounts inherited across user
    # namespaces. Check the sole exception before cloning and again after pivot.
    with Path("/proc/self/mountinfo").open() as mounts:
        if not locked_init(mounts):
            bind(Path("/usr"), target, MS_RDONLY | MS_NODEV)
            return
    require(INIT.resolve(strict=True) == INIT and stat.S_ISREG(INIT.lstat().st_mode)
            and INIT.stat().st_size == 845272
            and hashlib.sha256(INIT.read_bytes()).hexdigest() == INIT_SHA256,
            "unapproved docker-init")
    source_ids[INIT] = mount_source_identity(INIT)
    mount(Path("/usr"), target, flags=MS_BIND | MS_REC)
    flags = MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV
    mount(None, target, flags=flags)
    mount(None, target / "sbin/docker-init", flags=flags | MS_NOEXEC)
    expected[str(INIT)] = {"ro", "nosuid", "nodev", "noexec"}


def status(path="/proc/self/status"):
    return dict((key, value.strip()) for key, value in
                (row.split(":", 1) for row in Path(path).read_text().splitlines()))


def namespace_identifiers(pid="self"):
    return {name: os.readlink(f"/proc/{pid}/ns/{name}")
            for name in ("mnt", "pid", "net", "user")}


def mount_source_identity(path):
    info = path.stat(follow_symlinks=False)
    return (info.st_dev, info.st_ino, info.st_mode)


def scratch_counters(fd):
    info = os.fstat(fd)
    counters = os.fstatvfs(fd)
    require(stat.S_ISDIR(info.st_mode) and counters.f_frsize > 0
            and counters.f_blocks * counters.f_frsize == SCRATCH_BYTES
            and counters.f_files == SCRATCH_INODES
            and 0 <= counters.f_bavail <= counters.f_bfree <= counters.f_blocks
            and 0 <= counters.f_ffree <= SCRATCH_INODES, "bounded scratch counters differ from policy")
    return {"bytes": (counters.f_blocks - counters.f_bfree) * counters.f_frsize,
            "inodes": SCRATCH_INODES - counters.f_ffree}


def verify_scratch(fd, mounts, mount_id):
    info = os.fstat(fd)
    device = f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"
    [line] = [row for row in mounts if row.split()[0] == str(mount_id)]
    before, _, after = line.partition(" - ")
    fields = before.split()
    kind, _, _ = after.split()
    require(kind == "tmpfs" and len(fields) == 6 and fields[2:5] == [device, "/", "/tmp"]
            and {"rw", "nodev", "nosuid", "noexec"} <= set(fields[5].split(",")),
            "unverified bounded scratch mount identity or propagation")
    return scratch_counters(fd)


class PhaseGroup:
    """Own one leaf below the run's approved, predelegated cgroup parent."""

    def __init__(self, parent, name):
        require(parent.is_relative_to(CGROUP_ROOT) and parent != CGROUP_ROOT
                and parent.resolve(strict=True) == parent and parent.stat().st_uid == os.getuid()
                and not parent.stat().st_mode & 0o022, "invalid delegated cgroup parent")
        require({"memory", "pids"} <= set((parent / "cgroup.subtree_control").read_text().split()),
                "memory and pids are not delegated")
        self.path = parent / name
        self.path.mkdir()
        self.closed = False
        try:
            for entry, value in self.limits().items():
                (self.path / entry).write_text(value, encoding="ascii")
            self.initial = self.events()
            require(self.initial == {"memory.max": 0, "memory.oom": 0, "memory.oom_kill": 0, "pids.max": 0},
                    "new phase cgroup has unexpected limit history")
        except BaseException:
            self.path.rmdir()
            raise

    @staticmethod
    def limits():
        return {"memory.max": str(MEMORY_BYTES), "memory.swap.max": "0", "pids.max": str(PIDS)}

    def attach(self):
        (self.path / "cgroup.procs").write_text(str(os.getpid()), encoding="ascii")

    def events(self):
        result = {}
        for controller, selected in (("memory", ("max", "oom", "oom_kill")), ("pids", ("max",))):
            events = dict(row.split() for row in (self.path / f"{controller}.events").read_text().splitlines())
            for key in selected:
                result[f"{controller}.{key}"] = int(events[key])
        return result

    def observe(self, members=(), *, require_success=True):
        require(all((self.path / entry).read_text().strip() == value
                    for entry, value in self.limits().items()), "phase cgroup limits changed")
        if members:
            # The verified launcher and stopped-at-permit namespace PID 1
            # must both belong to the same leaf before the worker can start.
            actual = {int(value) for value in (self.path / "cgroup.procs").read_text().split()}
            require(actual == set(members), "phase cgroup membership was not established")
        events = self.events()
        if require_success:
            require(events == self.initial, f"phase cgroup resource limit hit: {events}")
        return events

    def verify_members(self, launcher, init, pid_namespace):
        procs = self.path / "cgroup.procs"
        for pid in set(procs.read_text().split()) - {str(launcher), str(init)}:
            try:
                require(os.readlink(f"/proc/{pid}/ns/pid") == pid_namespace,
                        "phase cgroup contains a foreign process")
            except FileNotFoundError:
                require(pid not in procs.read_text().split(), "phase cgroup member cannot be identified")

    def close(self, deadline, *, recover=False):
        require(not self.closed, "phase cgroup was already closed")
        remove_phase_group(self.path, deadline, recover=recover)
        self.closed = True


def remove_phase_group(path, deadline, *, recover=False):
    try:
        populated = lambda: dict(row.split() for row in (path / "cgroup.events").read_text().splitlines())["populated"]
        while populated() != "0":
            require(time.monotonic() < deadline, "phase cgroup failed to drain")
            if recover:
                (path / "cgroup.kill").write_text("1", encoding="ascii")
            time.sleep(0.01)
        path.rmdir()
    except FileNotFoundError:
        require(recover and not path.exists(), "phase cgroup disappeared before verified cleanup")
    require(not path.exists(), "phase cgroup was not removed")


def prepare_root(root, scratch, sources, parent_namespaces, audit, control, *, probe_directory=None):
    require(os.getpid() == 1 and os.getuid() == os.getgid() == 0, "C2 init mapping")
    inside = namespace_identifiers()
    require(all(inside[name] != original for name, original in parent_namespaces.items()),
            "namespace identity reused from parent")
    require(Path("/proc/self/uid_map").read_text().split() == ["0", "1000", "1"]
            and Path("/proc/self/gid_map").read_text().split() == ["0", "1000", "1"],
            "unexpected C2 id maps")
    mount(None, "/", flags=MS_REC | MS_PRIVATE)
    bind(root, root, MS_NODEV | MS_NOEXEC)
    expected = {"/": {"ro", "nosuid", "nodev", "noexec"}}
    readonly = MS_RDONLY | MS_NODEV
    source_ids = {}
    for source in sources:
        source = Path(source)
        require(source.is_absolute() and source.resolve(strict=True) == source,
                f"invalid bind source: {source}")
        source_ids[source] = mount_source_identity(source)
        local = root / str(source).lstrip("/")
        local.parent.mkdir(parents=True, exist_ok=True)
        if source.is_dir():
            local.mkdir()
        else:
            local.touch(exist_ok=False)
        if source == Path("/usr"):
            bind_usr(local, expected, source_ids)
        else:
            bind(source, local, readonly)
        require(mount_source_identity(local) == source_ids[source], f"bind source changed: {source}")
        expected[str(source)] = {"ro", "nosuid", "nodev"}
    (root / "phase-control.json").touch()
    bind(control, root / "phase-control.json", readonly | MS_NOEXEC)
    expected["/phase-control.json"] = {"ro", "nosuid", "nodev", "noexec"}
    if probe_directory is not None:
        require(probe_directory == control.parent / "disposable-readonly"
                and probe_directory.resolve(strict=True) == probe_directory, "invalid disposable probe source")
        target = root / "disposable-readonly"
        target.mkdir()
        identity = mount_source_identity(probe_directory)
        bind(probe_directory, target, readonly | MS_NOEXEC)
        require(mount_source_identity(target) == identity, "disposable probe bind changed")
        source_ids[Path("/disposable-readonly")] = identity
        expected["/disposable-readonly"] = {"ro", "nosuid", "nodev", "noexec"}
    for alias in ("bin", "sbin", "lib", "lib64"):
        (root / alias).symlink_to("usr/" + alias)
    (root / "dev").mkdir()
    for name in ("null", "zero", "urandom"):
        local = root / "dev" / name
        local.touch()
        bind(Path("/dev") / name, local, MS_RDONLY | MS_NOEXEC)
        expected[f"/dev/{name}"] = {"ro", "nosuid", "noexec"}
    (root / "proc").mkdir()
    mount("proc", root / "proc", "proc", readonly | MS_NOSUID | MS_NOEXEC, "subset=pid")
    expected["/proc"] = {"ro", "nosuid", "nodev", "noexec"}
    (root / "tmp").mkdir()
    mount("tmpfs", root / "tmp", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
          f"size={SCRATCH_BYTES},nr_inodes={SCRATCH_INODES},mode=0700")
    shutil.copytree(scratch, root / "tmp", symlinks=True, dirs_exist_ok=True)
    expected["/tmp"] = {"rw", "nosuid", "nodev", "noexec"}

    # pivot_root uses the new root as the old-root mountpoint. Detach the
    # latter immediately, then lock the scaffold against changes.
    os.chdir(root)
    require(os.uname().machine == "x86_64", "unqualified native pivot_root ABI")
    checked(LIBC.syscall(155, ctypes.c_char_p(b"."), ctypes.c_char_p(b".")))
    checked(LIBC.umount2(ctypes.c_char_p(b"."), MNT_DETACH))
    os.chdir("/")
    mount(None, "/", flags=MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC)

    seen = {}
    scratch_id = None
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split(" - ", 1)[0].split()
        target = fields[4]
        require(target in expected and target not in seen and len(fields) == 6,
                "unexpected or shared mount in workload root")
        seen[target] = set(fields[5].split(","))
        if target == "/tmp":
            scratch_id = int(fields[0])
    require(seen.keys() == expected.keys()
            and all(options <= seen[name] for name, options in expected.items()), "mount policy mismatch")
    require(all(mount_source_identity(source) == identity for source, identity in source_ids.items()),
            "mounted input identity changed after pivot")
    require(Path("/proc/1/status").exists() and os.readlink("/proc/self") == "1"
            and not Path("/proc").joinpath("sys").exists(), "unexpected procfs view")
    require(stat.S_ISREG(audit.lstat().st_mode), "approved audit bind is missing")
    return inside, scratch_id


def offline(python, host_net, helper_fd):
    links = subprocess.check_output(["/usr/sbin/ip", "-j", "link", "show"], env=ENV)
    import json
    interfaces = json.loads(links)
    require(len(interfaces) == 1 and interfaces[0]["ifname"] == "lo"
            and "UP" not in interfaces[0]["flags"], "unexpected offline interfaces")
    subprocess.run(
        ["/bin/bash", f"/proc/self/fd/{helper_fd}", "offline",
         str(python), host_net, "/tmp/network.log"],
        check=True, env={**ENV, "TMPDIR": "/tmp"}, stdin=subprocess.DEVNULL, pass_fds=(helper_fd,),
    )


def drop_worker_authority():
    """Close routes to new namespaces and remove setup capability permanently."""
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT, LIMIT))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    prctl(38, 1)  # PR_SET_NO_NEW_PRIVS
    prctl(28, 0xEF)  # Lock NOROOT, NO_SETUID_FIXUP and NO_CAP_AMBIENT_RAISE.
    prctl(47, 4)  # Clear ambient capabilities.
    for capability in range(int(Path("/proc/sys/kernel/cap_last_cap").read_text()) + 1 if
                            Path("/proc/sys/kernel/cap_last_cap").exists() else 41):
        prctl(24, capability)
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    caps = (ctypes.c_uint32 * 6)()
    checked(LIBC.capset(header, caps))
    install_seccomp()
    require(resource.getrlimit(resource.RLIMIT_FSIZE) == (LIMIT, LIMIT)
            and resource.getrlimit(resource.RLIMIT_CORE) == (0, 0),
            "worker resource limits differ from required hard and soft limits")
    observed = status()
    require(observed["NoNewPrivs"] == "1" and observed["Seccomp"] == "2"
            and all(int(observed[name], 16) == 0
                    for name in ("CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb")),
            "worker retained setup authority")


class Argument(ctypes.Structure):
    _fields_ = [("index", ctypes.c_uint), ("op", ctypes.c_int),
                ("mask", ctypes.c_uint64), ("value", ctypes.c_uint64)]


def install_seccomp():
    lib = ctypes.CDLL("/usr/lib/x86_64-linux-gnu/libseccomp.so.2")
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int,
                                           ctypes.c_uint, ctypes.POINTER(Argument)]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
    require(ctx, "cannot initialize worker seccomp")

    def deny(name, code=errno.EPERM, argument=None):
        syscall = lib.seccomp_syscall_resolve_name(name.encode())
        require(syscall >= 0 and lib.seccomp_rule_add_array(
            ctx, 0x00050000 | code, syscall, bool(argument),
            ctypes.byref(argument) if argument else None) == 0, f"cannot restrict {name}")

    try:
        for name in ("unshare", "setns", "mount", "umount2", "pivot_root", "chroot", "move_mount",
                     "open_tree", "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr",
                     "open_by_handle_at", "io_uring_setup", "io_uring_enter", "io_uring_register",
                     "pidfd_getfd", "ptrace", "process_vm_readv", "process_vm_writev", "bpf",
                     "keyctl", "add_key", "request_key", "mknod", "mknodat",
                     "userfaultfd", "perf_event_open"):
            deny(name)
        # Unix socketpairs still carry ordinary stream I/O, but a worker
        # must not queue scratch descriptors beyond the observer's fd view.
        # The trusted controller's descriptor handoff runs outside this filter.
        for name in ("sendmsg", "sendmmsg"):
            deny(name)
        deny("clone3", errno.ENOSYS)  # libc falls back to filterable clone.
        for flag in (0x80, 0x20000, 0x2000000, 0x4000000, 0x8000000, 0x10000000,
                     0x20000000, 0x40000000):
            deny("clone", argument=Argument(0, 7, flag, flag))  # SCMP_CMP_MASKED_EQ
        # CLONE_THREAD requires shared descriptor tables for bounded observation.
        deny("clone", argument=Argument(0, 7, 0x10400, 0x10000))
        # Nonzero modes can allocate blocks beyond the logical file size.
        deny("fallocate", argument=Argument(1, 1, 0, 0))  # SCMP_CMP_NE
        # The supported workload opens only IPv4/IPv6 sockets. Ordinary I/O
        # on internal Unix socketpairs remains available.
        deny("socket", argument=Argument(0, 6, 10, 0))  # SCMP_CMP_GT
        for family in (0, 1, 3, 4, 5, 6, 7, 8, 9):
            deny("socket", argument=Argument(0, 7, 0xffffffff, family))
        require(lib.seccomp_load(ctx) == 0, "cannot install worker seccomp")
    finally:
        lib.seccomp_release(ctx)
