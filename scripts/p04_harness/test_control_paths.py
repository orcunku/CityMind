"""Host-only contracts for production control paths. Never launched by Q9."""

import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
RUNNER = runpy.run_path(str(HERE / "runner.py"))


class ControlPaths(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="citymind-control-contract.")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for attribute in ("system.posix_acl_access", "system.posix_acl_default"):
            if attribute in os.listxattr(self.root):
                os.removexattr(self.root, attribute)

    def test_production_stage_gate_propagates_timeout(self):
        dispatches = []
        active = RUNNER["require_phase_active"]
        phase_failure = RUNNER["PhaseFailure"]

        def blocked_collection(phase, order):
            dispatches.append((phase, order))
            active(5, 5, phase)

        with self.assertRaisesRegex(phase_failure, "COLLECTION_TIMEOUT"):
            RUNNER["run_stages"](("collection", "execution"), blocked_collection)
        self.assertEqual(dispatches, [("collection", None)])

        dispatches.clear()
        accepted_order = ["fixture::test"]
        def blocked_execution(phase, order):
            dispatches.append((phase, order))
            if phase == "collection":
                return accepted_order, {"accepted": True}
            active(5, 5, phase)

        with self.assertRaisesRegex(phase_failure, "EXECUTION_TIMEOUT"):
            RUNNER["run_stages"](("collection", "execution"), blocked_execution)
        self.assertEqual(dispatches, [("collection", None), ("execution", accepted_order)])
        with self.assertRaisesRegex(phase_failure, "OBSERVER_LOST"):
            active(0, 5, "execution", observer_ready=True)

    def test_death_probe_refuses_evidence_collision_before_allocating_control_handles(self):
        (self.root / "Q7-guardian").mkdir()
        probe = RUNNER["qualification_death"]
        with patch.object(os, "pipe2", side_effect=AssertionError("allocated a pipe")):
            with self.assertRaises(FileExistsError):
                probe(None, None, None, None, self.root, self.root, "Q7-guardian", 0)

    def test_deadline_probe_rejects_unverified_teardown(self):
        from argparse import Namespace
        from unittest.mock import patch

        def dispatch(args, doc, baseline, kernel, phase, scratch, output, storage, order, **kw):
            if kw["case"] == "Q4-collection":
                return {"order": ["synthetic::test"], "configuration": {"plugins": []}}
            if kw["case"] == "Q4":
                self.assertEqual(order, ["synthetic::test"])
                self.assertEqual(kw["synthetic_configuration"], {"plugins": []})
            failure = RUNNER["PhaseFailure"](f"{phase.upper()}_TIMEOUT")
            failure.record = {"phase": phase, "startup_permitted": True,
                              "collection_started": phase == "collection",
                              "execution_started": phase == "execution",
                              "teardown": {"init_terminated": True, "launcher_reaped": True,
                                           "launcher_exit": -9, "cgroup_removed": True},
                              "publication": {name: {} for name in ("stdout", "stderr", "network.log")}}
            if corrupted:
                failure.record["teardown"]["init_terminated"] = None
            raise failure

        globals_ = RUNNER["qualification_deadline"].__globals__
        args = Namespace(deadline=RUNNER["time"].monotonic() + 30)
        with patch.dict(globals_, {"run_phase": dispatch, "Storage": lambda *args: None}):
            for case, expected in (("Q3", ["collection"]), ("Q4", ["collection", "execution"])):
                corrupted = False
                report = RUNNER["qualification_deadline"](args, {}, None, None, self.root, self.root, case)
                self.assertEqual(report["dispatches"], expected)
                corrupted = True
                with self.assertRaisesRegex(RuntimeError, "did not prove"):
                    RUNNER["qualification_deadline"](args, {}, None, None, self.root, self.root, case)

    def test_death_handle_handoff_rejects_mismatch_and_invalid_fd(self):
        from array import array
        import socket

        first = subprocess.Popen([sys.executable, "-ISB", "-c", "import time; time.sleep(20)"])
        second = subprocess.Popen([sys.executable, "-ISB", "-c", "import time; time.sleep(20)"])
        def stop(child):
            if child.poll() is None:
                child.kill()
            child.wait(timeout=3)
        self.addCleanup(stop, first)
        self.addCleanup(stop, second)
        fd = os.pidfd_open(first.pid)
        other = os.pidfd_open(second.pid)
        own = os.pidfd_open(os.getpid())
        pipe_read, pipe_write = os.pipe()
        for handle in (fd, other, own, pipe_read, pipe_write):
            self.addCleanup(os.close, handle)
        members = [first.pid, second.pid, os.getpid()]
        def exchange(handles):
            sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with sender, receiver:
                sender.sendmsg([RUNNER["encode"]({"members": members, "startup_permitted": False})],
                               [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", handles))])
                return RUNNER["receive_death_probe"](receiver)

        receipt, copies = exchange([fd, other, own])
        try:
            self.assertEqual(receipt["members"], members)
            self.assertTrue(all(not os.get_inheritable(handle) for handle in copies))
        finally:
            for handle in copies:
                os.close(handle)
        for handles in ([other, fd, own], [pipe_read, other, own]):
            with self.subTest(handles=handles), self.assertRaisesRegex(RuntimeError, "mismatched"):
                exchange(handles)
        stop(first)
        with self.assertRaisesRegex(RuntimeError, "stale"):
            exchange([fd, other, own])

    def test_teardown_observes_owned_children_and_rejects_closed_handle(self):
        import time

        sleeper = [sys.executable, "-ISB", "-c", "import time; time.sleep(20)"]
        launcher = subprocess.Popen(sleeper)
        payload = subprocess.Popen(sleeper)
        try:
            fd = os.pidfd_open(payload.pid)
            try:
                outcome = RUNNER["teardown_phase"](launcher, fd, {}, time.monotonic() + 3)
                self.assertTrue(outcome["init_terminated"])
                self.assertTrue(outcome["launcher_reaped"])
                self.assertLess(outcome["launcher_exit"], 0)
                no_handle = RUNNER["teardown_phase"](launcher, None, {}, time.monotonic() + 3)
                self.assertIsNone(no_handle["init_terminated"])
            finally:
                os.close(fd)
            with self.assertRaisesRegex(RuntimeError, "invalid process wait handle"):
                RUNNER["pidfd_dead"](fd)
        finally:
            for process in (launcher, payload):
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=3)

    def test_private_output_rejects_shared_and_preexisting_destinations(self):
        create = RUNNER["create_private_output"]
        target = self.root / "authorized"
        create(target)
        self.assertEqual(target.stat().st_mode & 0o777, 0o700)
        self.assertEqual(os.listxattr(target), [])
        with self.assertRaises(FileExistsError):
            create(target)
        shared = self.root / "shared"
        shared.mkdir()
        shared.chmod(0o770)
        with self.assertRaisesRegex(RuntimeError, "Owner-private"):
            create(shared / "child")
        self.assertFalse((shared / "child").exists())
        alias = self.root / "alias"
        alias.symlink_to(shared)
        with self.assertRaisesRegex(RuntimeError, "invalid report destination"):
            create(alias / "child")

    def test_mapped_unlinked_inode_is_deduplicated_or_fails_closed(self):
        import mmap
        import time

        path = self.root / "mapped-scratch"
        with path.open("w+b") as file:
            file.truncate(8192)
            mapping = mmap.mmap(file.fileno(), 8192)
            info = os.fstat(file.fileno())
            path.unlink()
        self.addCleanup(mapping.close)
        key = (info.st_dev, info.st_ino)
        entries = {key: (info.st_size, info.st_blocks * 512)}
        deleted = set()
        deadline = time.monotonic() + 2
        account = RUNNER["account_deleted_mappings"]
        account(os.getpid(), info.st_dev, deadline, entries, deleted,
                lambda observed: self.fail("mapping already covered by inode key"))
        self.assertEqual(deleted, {key})
        entries.clear()
        deleted.clear()
        def add(observed):
            entries[(observed.st_dev, observed.st_ino)] = (observed.st_size, observed.st_blocks * 512)
        with open("/proc/self/maps", encoding="utf-8", errors="surrogateescape") as mappings:
            intervals = [interval for interval, inode in RUNNER["deleted_mapping_keys"](
                mappings, info.st_dev, deadline,
            ) if inode == info.st_ino]
        self.assertTrue(intervals, "the live mapping must remain in the process map")
        try:
            for interval in intervals:
                os.stat(f"/proc/self/map_files/{interval}")
        except PermissionError:
            with self.assertRaisesRegex(RuntimeError, "mapped-only deleted scratch allocation is unobservable"):
                account(os.getpid(), info.st_dev, deadline, entries, deleted, add)
            self.assertEqual(entries, {})
            self.assertEqual(deleted, set())
        else:
            account(os.getpid(), info.st_dev, deadline, entries, deleted, add)
            self.assertEqual(deleted, {key})
            self.assertEqual(entries[key], (info.st_size, info.st_blocks * 512))

    def test_unobservable_mapping_refuses_accounting(self):
        import time

        dev = self.root.stat().st_dev
        major, minor = os.major(dev), os.minor(dev)
        (self.root / "maps").write_text(
            f"1000-2000 rw-s 00000000 {major:x}:{minor:x} 7 /tmp/held (deleted)\n"
        )
        fd = os.open(self.root, os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        entries, deleted = {}, set()
        with patch.object(os, "stat", side_effect=PermissionError("unavailable")):
            with self.assertRaisesRegex(RuntimeError, "mapped-only deleted scratch allocation is unobservable"):
                RUNNER["account_deleted_mappings"](1, dev, time.monotonic() + 2, entries, deleted,
                                                    self.fail, process_fd=fd)
        self.assertEqual(entries, {})
        self.assertEqual(deleted, set())

    def test_overlay_scratch_mapping_identity_is_refused(self):
        guard = RUNNER["require_mapping_device"]
        dev = os.makedev(8, 1)
        guard(dev, ["1 0 8:1 / /tmp rw - ext4 /dev/example rw"])
        for mounts in ([], ["1 0 8:1 / /tmp rw - overlay overlay rw"]):
            with self.assertRaisesRegex(RuntimeError, "unsupported scratch mapping device"):
                guard(dev, mounts)

    def test_worker_filter_refuses_descriptor_transfer(self):
        probe = """
from array import array
import ctypes
import errno
import os
import runpy
import socket
import sys
import tempfile
import threading

kernel = runpy.run_path(sys.argv[1])
with tempfile.TemporaryFile(dir=sys.argv[2]) as scratch:
    sender, receiver = socket.socketpair()
    with sender, receiver:
        kernel["prctl"](38, 1)
        kernel["install_seccomp"]()
        sender.sendall(b"ok")
        assert receiver.recv(2) == b"ok"
        try:
            socket.socket(socket.AF_UNIX)
        except PermissionError as exc:
            assert exc.errno == errno.EPERM
        else:
            raise AssertionError("worker opened an unsupported socket")
        ran = []
        thread = threading.Thread(target=lambda: ran.append(True))
        thread.start()
        thread.join()
        assert ran == [True]
        os.posix_fallocate(scratch.fileno(), 0, 4096)
        try:
            sender.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                     array("i", [scratch.fileno()]))])
        except OSError as exc:
            assert exc.errno == errno.EPERM
        else:
            raise AssertionError("worker queued a descriptor")
        libc = ctypes.CDLL(None, use_errno=True)
        assert libc.fallocate(-1, 1, 0, 4096) == -1
        assert ctypes.get_errno() == errno.EPERM
        assert libc.sendmmsg(-1, None, 1, 0) == -1
        assert ctypes.get_errno() == errno.EPERM
"""
        result = subprocess.run(
            [sys.executable, "-ISB", "-c", probe, str(HERE / "containment.py"), str(self.root)],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_worker_filter_preserves_internet_socket_creation(self):
        probe = """
import runpy
import socket
import sys

kernel = runpy.run_path(sys.argv[1])

def check(stage):
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            with socket.socket(family):
                pass
        except OSError as exc:
            raise RuntimeError(f"{stage}: {family.name} socket creation failed") from exc

check("before worker filter")
kernel["prctl"](38, 1)
kernel["install_seccomp"]()
check("after worker filter")
"""
        result = subprocess.run(
            [sys.executable, "-ISB", "-c", probe, str(HERE / "containment.py")],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_task_only_descriptor_is_counted_and_dead_leader_fails_closed(self):
        state = self.root / "state"
        out = self.root / "output"
        state.mkdir()
        out.mkdir()
        proc = self.root / "proc"
        for name in ("ns", "task/10/fd", "task/11/fd", "task/11/fdinfo"):
            (proc / name).mkdir(parents=True)
        (proc / "ns/pid").symlink_to("pid:[42]")
        (proc / "limits").write_text(
            "Max file size 8388608 8388608 bytes\nMax core file size 0 0 bytes\n"
        )
        (proc / "maps").touch()
        (proc / "status").write_text("State: S (sleeping)\n")
        open_fd = os.open(state / "held", os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, open_fd)
        os.write(open_fd, b"task-only file")
        (state / "held").unlink()
        info = os.fstat(open_fd)
        (proc / "task/11/fd/7").symlink_to(f"/proc/self/fd/{open_fd}")
        (proc / "task/11/fdinfo/7").write_text("mnt_id:\t21\n")
        real_open = os.open

        def proc_open(path, *args, **kwargs):
            return real_open(proc if path == "/proc/10" else path, *args, **kwargs)

        sample = RUNNER["Storage"](state, out)
        with patch.dict(sample.sample.__globals__, process_members=lambda *args: iter((10,))):
            with patch.object(os, "open", side_effect=proc_open):
                sample.sample(init_pid=1, pid_namespace="pid:[42]", scratch_mount=21)
                self.assertEqual(sample.last_deleted, {
                    "inodes": 1, "logical": info.st_size, "allocated": info.st_blocks * 512,
                })
                (proc / "status").write_text("State: Z (zombie)\n")
                with self.assertRaisesRegex(RuntimeError, "leader unavailable"):
                    sample.sample(init_pid=1, pid_namespace="pid:[42]", scratch_mount=21)

    def test_marker_requires_a_regular_leaf_without_following_symlinks(self):
        marker = RUNNER["regular_marker"]
        (self.root / "file").touch()
        (self.root / "alias").symlink_to(self.root / "file")
        self.assertTrue(marker(self.root, "file"))
        with self.assertRaisesRegex(RuntimeError, "invalid marker leaf"):
            marker(self.root, "alias")
        self.assertFalse(marker(self.root, "missing"))

    def test_worker_limit_observation_requires_both_bounds_and_units(self):
        verify = RUNNER["verify_worker_limits"]
        exact = ["Max file size     8388608     8388608     bytes",
                 "Max core file size     0     0     bytes"]
        verify(exact)
        for limits in (exact[:1], [exact[0].replace("8388608", "unlimited", 1), exact[1]],
                       [exact[0], exact[1].replace("bytes", "files")], exact + exact[:1]):
            with self.assertRaises(RuntimeError):
                verify(limits)

    def test_sparse_hardlinks_are_counted_once_in_both_dimensions(self):
        state = self.root / "state"
        out = self.root / "output"
        state.mkdir()
        out.mkdir()
        path = state / "sparse"
        with path.open("wb") as file:
            file.truncate(1024**2)
        os.link(path, state / "alias")
        entries = [item.stat() for item in (state, out, path)]
        sample = RUNNER["Storage"](state, out)
        sample.sample()
        result = sample.results()
        self.assertEqual(result["logical_peak"], sum(item.st_size for item in entries))
        self.assertEqual(result["allocated_peak"], sum(item.st_blocks * 512 for item in entries))

    def test_observer_failure_does_not_invent_teardown(self):
        path = self.root / "observer-failure.json"
        RUNNER["publish_observer_failure"](self.root, "pin", "GUARDIAN_TIMEOUT", None)
        record = json.loads(path.read_bytes())
        self.assertEqual(record["state"], "NON_SUCCESS")
        self.assertEqual(record["classification"], "GUARDIAN_TIMEOUT")
        self.assertIsNone(record["phase"])
        self.assertIsNone(record["startup_permitted"])
        self.assertIsNone(record["teardown"])
        self.assertIsNone(record["guardian_wait"])
        self.assertEqual(record["cleanup"], "unverified")

    def test_observer_dispatch_uses_authenticated_output_and_deadline(self):
        from argparse import Namespace
        from unittest.mock import patch
        output = self.root / "authorized"
        doc = {"purpose": "configuration", "output": str(output), "code": {},
               "containment": {"version": 1, "cgroup_parent": "/sys/fs/cgroup/authorized-test"},
               "phases": {"collection": {"discover_configuration": True}}}
        args = Namespace(output=self.root / "altered", deadline=float("inf"), release_sha256="pin")

        def guardian(bound, release, baseline):
            RUNNER["publish"](bound.output / "observed-authority.json", RUNNER["encode"]({
                "output": str(bound.output), "deadline": bound.deadline,
                "phase": list(RUNNER["release_phases"](release)),
            }))
            return 1

        now = RUNNER["time"].monotonic()
        globals_ = RUNNER["observe"].__globals__
        from types import SimpleNamespace
        recovered = []
        kernel = SimpleNamespace(remove_phase_group=lambda path, *_args, **_kwargs: recovered.append(path))
        with patch.dict(globals_, {"verified_module": lambda *args: kernel, "guardian": guardian, "EVIDENCE_ROOT": None}):
            with self.assertRaisesRegex(RuntimeError, "guardian did not pass"):
                RUNNER["observe"](args, doc)
        self.assertEqual(recovered, [Path("/sys/fs/cgroup/authorized-test/citymind-pin-collection")])
        observed = json.loads((output / "observed-authority.json").read_bytes())
        self.assertEqual(observed["output"], str(output))
        self.assertEqual(observed["phase"], ["collection"])
        self.assertGreaterEqual(observed["deadline"], now + 600)
        self.assertLessEqual(observed["deadline"], RUNNER["time"].monotonic() + 600)
        self.assertFalse((self.root / "altered").exists())
        self.assertEqual(json.loads((output / "observer-failure.json").read_bytes())["guardian_wait"], 1)

    def test_direct_guardian_dispatch_is_not_a_command(self):
        for action in ("guardian", "qualification-child"):
            completed = subprocess.run(
                [sys.executable, "-ISB", str(HERE / "runner.py"), "--release", "unused",
                 "--release-sha256", "unused", action, "--deadline", "9000", "--output", str(self.root)],
                timeout=3, capture_output=True, check=False)
            self.assertEqual(completed.returncode, 2)
            self.assertIn(b"invalid choice", completed.stderr)


if __name__ == "__main__":
    unittest.main()
