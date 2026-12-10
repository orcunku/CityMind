"""Host-only contracts for production control paths. Never launched by Q9."""

import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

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
                                           "launcher_exit": -9},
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
               "phases": {"collection": {"discover_configuration": True}}}
        args = Namespace(output=self.root / "altered", deadline=float("inf"), release_sha256="pin")

        def guardian(bound, release, baseline, kernel):
            RUNNER["publish"](bound.output / "observed-authority.json", RUNNER["encode"]({
                "output": str(bound.output), "deadline": bound.deadline,
                "phase": list(RUNNER["release_phases"](release)),
            }))
            return 1

        now = RUNNER["time"].monotonic()
        globals_ = RUNNER["observe"].__globals__
        with patch.dict(globals_, {"boot": lambda code: (None, None), "guardian": guardian}):
            with self.assertRaisesRegex(RuntimeError, "guardian did not pass"):
                RUNNER["observe"](args, doc)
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
