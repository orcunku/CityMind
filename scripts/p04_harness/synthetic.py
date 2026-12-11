"""Finite stand-ins for qualifying the C2 launcher without importing CityMind."""

import errno
import mmap
import json
import os
from pathlib import Path
import stat
import time


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def deny_write(path):
    try:
        with path.open("ab"):
            pass
    except OSError as exc:
        check(exc.errno in {errno.EROFS, errno.EPERM, errno.EACCES}, "unexpected write error")
    else:
        raise RuntimeError("protected sentinel admitted a writable descriptor")


def test_boundary():
    for descriptor in Path("/proc/self/fd").iterdir():
        fd = int(descriptor.name)
        try:
            meta = os.fstat(fd)
        except OSError as exc:
            if exc.errno == errno.EBADF:
                continue
            raise
        check(fd in (0, 1, 2), "unexpected inherited worker descriptor")
        check(fd == 0 and stat.S_ISCHR(meta.st_mode) or fd in (1, 2) and stat.S_ISFIFO(meta.st_mode),
              "unexpected worker standard descriptor type")
    sentinel = Path("/phase-control.json")
    deny_write(sentinel)
    alias = Path("/tmp/sentinel-alias")
    alias.symlink_to(sentinel)
    deny_write(alias)
    for path in (Path("/proc/1/root/phase-control.json"), Path("/proc/self/root/phase-control.json")):
        deny_write(path)
    try:
        os.link(sentinel, "/tmp/sentinel-link")
    except OSError as exc:
        check(exc.errno in {errno.EXDEV, errno.EROFS, errno.EPERM, errno.EACCES}, "unexpected link error")
    else:
        raise RuntimeError("could link a protected inode into writable state")
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    check(libc.unshare(0x10000000) == -1 and ctypes.get_errno() == errno.EPERM,
          "worker reacquired user namespace authority")
    check(libc.mount(None, b"/", None, 32, None) == -1 and ctypes.get_errno() == errno.EPERM,
          "worker retained mount authority")
    Path("/tmp/synthetic-scratch").write_text("writable", encoding="ascii")


def leave_descendant():
    child = os.fork()
    if child == 0:
        os.setsid()
        if os.fork():
            os._exit(0)
        Path("/tmp/descendant-ready").write_text(str(os.getpid()), encoding="ascii")
        time.sleep(20)
        os._exit(0)
    os.waitpid(child, 0)
    deadline = time.monotonic() + 2
    while not Path("/tmp/descendant-ready").is_file():
        check(time.monotonic() < deadline, "synthetic descendant failed to start")
        time.sleep(0.01)


def sample_files():
    source = Path("/tmp/attributed")
    with source.open("w+b") as stream:
        stream.write(b"x" * (1024 * 1024))
        stream.flush()
        duplicate = source.with_name("attributed-link")
        os.link(source, duplicate)
        time.sleep(0.45)
        source.unlink()
        duplicate.unlink()
        info = os.fstat(stream.fileno())
        marker = Path("/tmp/deleted-open")
        pending = marker.with_suffix(".pending")
        pending.write_text(json.dumps({"logical": info.st_size, "allocated": info.st_blocks * 512}))
        pending.rename(marker)
        time.sleep(0.45)
    with Path("/tmp/large-file").open("wb") as stream:
        try:
            stream.truncate(8 * 1024**2 + 1)
        except OSError as exc:
            check(exc.errno == errno.EFBIG, "unexpected file limit failure")
        else:
            raise RuntimeError("regular-file cap failed")


def scratch_pressure():
    """Run real kernel storage pressure exclusively inside the Q8 mount."""
    root = Path("/tmp")
    probe = root / "bounded-pressure"
    probe.mkdir()
    before = os.statvfs(root)
    check(before.f_blocks * before.f_frsize == 48 * 1024**2 and before.f_files == 4096,
          "bounded scratch limits are absent")
    mapped = probe / "sparse"
    with mapped.open("w+b") as stream:
        stream.truncate(8 * 1024**2)
        with mmap.mmap(stream.fileno(), before.f_frsize) as view:
            mapped.unlink()
            stream.close()
            view[0] = 97
            check(view[0] == 97, "deleted shared scratch mapping lost data")
            time.sleep(0.25)
    names = []
    try:
        for index in range(before.f_files + 1):
            item = probe / f"inode-{index}"
            try:
                item.touch(exist_ok=False)
            except OSError as exc:
                check(exc.errno == errno.ENOSPC and os.statvfs(root).f_ffree == 0,
                      "scratch inode refusal lacked kernel limit evidence")
                break
            names.append(item)
        else:
            raise RuntimeError("scratch inode ceiling was not enforced")
    finally:
        for item in names:
            item.unlink()
    # O_TMPFILE exercises allocated bytes on inodes without directory entries.
    handles = []
    try:
        for _ in range(8):
            fd = os.open(probe, os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600)
            handles.append(fd)
            try:
                os.posix_fallocate(fd, 0, 8 * 1024**2)
            except OSError as exc:
                check(exc.errno == errno.ENOSPC, "scratch allocation failed for an unexpected reason")
                break
        else:
            raise RuntimeError("scratch block ceiling was not enforced")
    finally:
        for fd in handles:
            os.close(fd)
    probe.rmdir()
    after = os.statvfs(root)
    check(after.f_bfree == before.f_bfree and after.f_ffree == before.f_ffree + 1,
          "temporary scratch blocks or inodes did not reconcile")
    (root / "bounded-scratch-passed").write_text("blocks,inodes,mapped-only\n", encoding="ascii")


def main():
    case = json.loads(Path("/phase-control.json").read_bytes())["synthetic"]
    test_boundary()
    if case == "Q1":
        isolated = Path("/disposable-readonly")
        check((isolated / "sentinel").read_bytes() == b"CityMind disposable sentinel",
              "unexpected disposable sentinel")
        deny_write(isolated / "sentinel")
        try:
            with (isolated / "new-entry").open("xb"):
                pass
        except OSError as exc:
            check(exc.errno in {errno.EROFS, errno.EPERM, errno.EACCES}, "unexpected creation error")
        else:
            raise RuntimeError("protected disposable mount admitted file creation")
    if case in {"Q2-pass", "Q2-fail", "Q5", "Q6-init", "Q6-launcher", "Q7-guardian", "Q7-observer"}:
        leave_descendant()
    if case in {"Q3", "Q4", "Q6-init", "Q6-launcher", "Q7-guardian", "Q7-observer"}:
        time.sleep(20)
    if case in {"Q2-pass", "Q2-fail", "Q5"}:
        time.sleep(0.5)  # Give the guardian an observation before PID 1 triggers teardown.
    if case == "Q8":
        sample_files()
        scratch_pressure()
    return 7 if case == "Q2-fail" else 0


if __name__ == "__main__":
    raise SystemExit(main())
