#!/usr/bin/env python3
"""Verify kernel memory and PID events in disposable delegated cgroup leaves."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import time

from containment import PhaseGroup, require


MEMORY_PROBE = """
import mmap
with mmap.mmap(-1, 96 * 1024**2) as memory:
    for offset in range(0, len(memory), 4096):
        memory[offset] = 1
raise AssertionError("bounded allocation was not killed")
"""

PID_PROBE = """
import errno
import os
import signal
import time
children = []
try:
    for _ in range(16):
        try:
            pid = os.fork()
        except OSError as error:
            assert error.errno == errno.EAGAIN
            break
        if pid == 0:
            time.sleep(8)
            os._exit(0)
        children.append(pid)
    else:
        raise AssertionError("PID ceiling admitted every child")
finally:
    for child in children:
        os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)
"""


class ProbeGroup(PhaseGroup):
    @staticmethod
    def limits():
        return {"memory.max": str(32 * 1024**2), "memory.swap.max": "0", "pids.max": "8"}


def run(parent, name, source, expected_exit, event):
    group = ProbeGroup(parent, f"citymind-limit-test-{os.urandom(8).hex()}-{name}")
    try:
        result = subprocess.run(
            ["/usr/bin/python3", "-ISB", "-c", source], timeout=10,
            preexec_fn=group.attach, stdin=subprocess.DEVNULL, capture_output=True,
        )
        events = group.observe(require_success=False)
        require(result.returncode == expected_exit and events[event] > 0,
                f"kernel did not enforce {name}: exit={result.returncode} events={events}")
    finally:
        group.close(time.monotonic() + 2, recover=True)
    return {"case": name, "exit": result.returncode, "events": events, "cgroup_removed": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("delegated_parent", type=Path)
    args = parser.parse_args()
    print(json.dumps([
        run(args.delegated_parent, "memory", MEMORY_PROBE, -9, "memory.oom_kill"),
        run(args.delegated_parent, "pids", PID_PROBE, 0, "pids.max"),
    ], sort_keys=True))


if __name__ == "__main__":
    main()
