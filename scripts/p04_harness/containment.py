"""Linux namespace init support. Call only inside a verified fresh boundary."""

import ctypes
import errno
import os
from pathlib import Path
import resource
import stat
import subprocess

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


def status(path="/proc/self/status"):
    return dict((key, value.strip()) for key, value in
                (row.split(":", 1) for row in Path(path).read_text().splitlines()))


def namespace_identifiers(pid="self"):
    return {name: os.readlink(f"/proc/{pid}/ns/{name}")
            for name in ("mnt", "pid", "net", "user")}


def mount_source_identity(path):
    info = path.stat(follow_symlinks=False)
    return (info.st_dev, info.st_ino, info.st_mode)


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
    bind(scratch, root / "tmp", MS_NODEV | MS_NOEXEC)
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
