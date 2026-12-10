"""Owner-pinned bootstrap for reading and executing one runner byte snapshot."""

import hashlib
import os
from pathlib import Path
import stat
import sys
import time


def main():
    started = time.monotonic()
    if len(sys.argv) < 4:
        raise SystemExit("usage: launch_verified.py ABSOLUTE_RUNNER OWNER_RUNNER_SHA256 RUNNER_ARGS...")
    if dict(os.environ) != {"PATH": "/usr/bin:/bin", "LC_ALL": "C"} or not (
            sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and os.path.samefile("/proc/self/exe", "/usr/bin/python3")):
        raise SystemExit("use the independently pinned system interpreter and -ISB")
    source = Path(sys.argv[1])
    pin = sys.argv[2]
    if not source.is_absolute() or ".." in source.parts or source.name != "runner.py":
        raise SystemExit("invalid runner path")
    directory = os.open("/", os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for component in source.parent.parts[1:]:
            child = os.open(component, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = child
        with os.fdopen(os.open(source.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                               dir_fd=directory), "rb") as stream:
            start = os.fstat(stream.fileno())
            if not stat.S_ISREG(start.st_mode) or start.st_nlink != 1 or start.st_size > 1024**2:
                raise SystemExit("unsafe runner input")
            payload = stream.read(start.st_size + 1)
            final = os.fstat(stream.fileno())
            entry = os.stat(source.name, dir_fd=directory, follow_symlinks=False)
            stable = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_nlink,
                                  row.st_size, row.st_mtime_ns, row.st_ctime_ns)
            if (stable(start) != stable(final) or stable(start) != stable(entry)
                    or len(payload) != start.st_size or hashlib.sha256(payload).hexdigest() != pin):
                raise SystemExit("runner authentication failed")
    finally:
        os.close(directory)
    sys.argv = [str(source), *sys.argv[3:]]
    exec(compile(payload, str(source), "exec"), {"__name__": "__main__", "__file__": str(source),
                                               "OWNER_RUNNER_BYTES": payload, "OWNER_STARTED": started})


if __name__ == "__main__":
    main()
