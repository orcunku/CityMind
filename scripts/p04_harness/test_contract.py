"""Non-namespace tests with synthetic input only.

Run with the approved virtual environment's Python. This never collects the
96 CityMind evidence fixtures or starts a namespace.
"""

import hashlib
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
PLUGIN = HERE / "evidence_plugin.py"


class Contract(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="citymind-c2-contract.")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_network_evidence_uses_pre_permit_bytes(self):
        path = self.root / "network.log"
        path.write_bytes(b"trusted preflight")
        captured = RUNNER["capture_network_evidence"](self.root)
        path.write_bytes(b"worker rewrite")
        RUNNER["publish"](self.root / "published.log", captured)
        self.assertEqual((self.root / "published.log").read_bytes(), b"trusted preflight")

    def test_socket_filter_uses_kernel_family_width(self):
        from unittest.mock import Mock, patch

        kernel = runpy.run_path(str(HERE / "containment.py"))
        library = Mock()
        library.seccomp_syscall_resolve_name.side_effect = lambda name: 1 if name == b"socket" else 2
        socket_rules = []

        def record(context, action, syscall, count, argument):
            if syscall == 1:
                rule = argument._obj
                socket_rules.append(tuple(getattr(rule, field) for field, _ in rule._fields_))
            return 0

        library.seccomp_rule_add_array.side_effect = record
        library.seccomp_load.return_value = 0
        with patch("ctypes.CDLL", return_value=library):
            kernel["install_seccomp"]()
        self.assertEqual(socket_rules, [(0, 6, 10, 0)] + [(0, 7, 0xffffffff, family) for family in (0, 1, 3, 4, 5, 6, 7, 8, 9)])

    def test_terminal_ledger_rejects_bad_outcomes(self):
        approved = {"inventory": ["tests/evidence/test_evidence.py::test_case"], "configuration": {"root": "/test"}}
        case = approved["inventory"][0]
        events = [[case.removeprefix("tests/evidence/"), name, True]
                  for name in ("start", "setup", "call", "teardown", "finish")]
        complete = {"order": [case], "configuration": approved["configuration"],
                    "final_configuration": approved["configuration"], "events": events,
                    "pytest_exit": 0, "problems": []}
        path = self.root / "ledger.json"
        path.write_text(json.dumps(complete))
        _, order = RUNNER["ledger"](path, approved, "execution", [case])
        self.assertEqual(order, [case])
        for alteration in ({"events": events[:-1]}, {"events": events + events}, {"pytest_exit": 7},
                           {"final_configuration": {}}, {"problems": [["warning"]]},
                           {"events": [*events[:-1], [case, "finish", False]]}):
            with self.subTest(alteration=alteration):
                path.write_text(json.dumps({**complete, **alteration}))
                with self.assertRaises(RuntimeError):
                    RUNNER["ledger"](path, approved, "execution", [case])

    def test_configuration_discovery_is_separate_from_fixture_release(self):
        phases = RUNNER["release_phases"]
        pinned = {"collection": {"configuration": {}}, "execution": {"configuration": {}}}
        self.assertEqual(phases({"purpose": "fixtures", "phases": pinned}), ("collection", "execution"))
        for phase in pinned:
            tampered = {**pinned, phase: {**pinned[phase], "discover_configuration": True}}
            with self.assertRaises(RuntimeError):
                phases({"purpose": "fixtures", "phases": tampered})
        discover = {"collection": {"discover_configuration": True}}
        self.assertEqual(phases({"purpose": "configuration", "phases": discover}), ("collection",))
        with self.assertRaises(RuntimeError):
            phases({"purpose": "configuration", "phases": {**pinned, **discover}})

    def test_exclusive_publication(self):
        path = self.root / "result"
        result = RUNNER["publish"](path, b"sentinel")
        self.assertEqual(result["sha256"], hashlib.sha256(b"sentinel").hexdigest())
        with self.assertRaises(FileExistsError):
            RUNNER["publish"](path, b"replacement")
        with self.assertRaises(FileExistsError):
            RUNNER["publish"](path, b"second attempt")
        self.assertEqual(path.read_bytes(), b"sentinel")
        staged = list(self.root.glob(".result.*.pending"))
        self.assertCountEqual([item.read_bytes() for item in staged], [b"replacement", b"second attempt"])
        self.assertTrue(all(item.stat().st_nlink == 1 for item in staged))

    def test_cleanup_refuses_unknown_directory_identity(self):
        target = self.root / "private"
        target.mkdir()
        (target / "sentinel").touch()
        with self.assertRaises(RuntimeError):
            RUNNER["secure_cleanup"](target, (0, 0))
        self.assertTrue((target / "sentinel").is_file())

    def test_logical_storage_deduplicates_names(self):
        state = self.root / "state"
        output = self.root / "output"
        state.mkdir()
        output.mkdir()
        path = state / "payload"
        path.write_bytes(b"X" * 10000)
        os.link(path, state / "alias")
        storage = RUNNER["Storage"](state, output)
        storage.sample()
        total = sum(st.stat().st_size for st in (state, output, path))
        self.assertEqual(storage.results()["logical_peak"], total)

    def invoke_plugin(self, control, phase, *options):
        (self.root / "control.json").write_text(json.dumps(control))
        Path(control["ledger"]).unlink(missing_ok=True)
        args = [sys.executable, "-B", "-W", "error", "-m", "pytest", "-p", "no:cacheprovider",
                "-p", "evidence_plugin", "--citymind-control", str(self.root / "control.json"),
                "-q", *options]
        if phase == "collection":
            args.append("--collect-only")
        environment = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(HERE),
                       "PYTHON_DOTENV_DISABLED": "1", "CITYMIND_OBSERVABILITY_ENABLED": "false"}
        if os.getenv("CITYMIND_CONTRACT_AUTOLOAD") != "1":
            environment["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
        result = subprocess.run(args + [control["file"]], cwd=self.root, timeout=12, capture_output=True,
                                env=environment)
        if not Path(control["ledger"]).is_file():
            self.fail(result.stdout.decode() + result.stderr.decode())
        return result, json.loads(Path(control["ledger"]).read_bytes())

    def test_native_plugin_gates_exact_collection_and_execution(self):
        fixture = self.root / "test_synthetic.py"
        conftest = self.root / "conftest.py"
        conftest.write_text(
            "from pathlib import Path\nimport pytest\n"
            "@pytest.hookimpl(tryfirst=True)\n"
            "def pytest_runtestloop(session):\n"
            "    if Path('late-enable').is_file():\n"
            "        session.config.pluginmanager.register(object(), 'synthetic-late')\n"
        )
        source = ("from pathlib import Path\nimport pytest\n"
                  "def test_synthetic():\n"
                  "    Path('executed').write_text('first')\n"
                  "def test_second():\n"
                  "    with Path('executed').open('a') as marker:\n"
                  "        marker.write(' second')\n"
                  "invalid = Path('invalid-enable').is_file()\n"
                  "def test_skip():\n"
                  "    if invalid: pytest.skip('synthetic skip')\n"
                  "def test_xfail():\n"
                  "    if invalid: pytest.xfail('synthetic xfail')\n"
                  "@pytest.mark.xfail(condition=invalid, reason='synthetic xpass')\n"
                  "def test_xpass():\n"
                  "    pass\n")
        fixture.write_text(source)
        prefix = "synthetic/test_synthetic.py"
        order = [f"{prefix}::{name}" for name in ("test_synthetic", "test_second", "test_skip", "test_xfail", "test_xpass")]
        marker = self.root / "executed"
        control = {"file": str(fixture), "canonical_file": prefix, "inventory": order,
                   "phase": "collection", "order": None, "ledger": str(self.root / "ledger.json"),
                   "configuration": None}
        rejected, discovered = self.invoke_plugin(control, "collection")
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIsNotNone(discovered["configuration"])
        if os.getenv("CITYMIND_CONTRACT_AUTOLOAD") == "1":
            self.assertEqual(discovered["configuration"]["entry_points"],
                             [["anyio", "4.16.0"], ["langsmith", "0.16.10"]])
        approved = {**control, "configuration": discovered["configuration"]}
        collected, ledger = self.invoke_plugin(approved, "collection")
        self.assertEqual(collected.returncode, 0, collected.stderr.decode())
        self.assertEqual(ledger["events"], [])
        self.assertEqual(ledger["order"], order)
        self.assertEqual(ledger["configuration"], ledger["final_configuration"])
        self.assertFalse(marker.exists())
        approved.update(phase="execution", order=order)
        for policy in ({"inventory": []}, {"order": order[::-1]}):
            bad, _ = self.invoke_plugin({**approved, **policy}, "execution")
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse(marker.exists())
        deselected, ledger = self.invoke_plugin(approved, "execution", "-k", "does_not_match")
        self.assertNotEqual(deselected.returncode, 0)
        self.assertIn(["deselected", len(order)], ledger["problems"])
        self.assertFalse(marker.exists())
        for preamble in ("import warnings\nwarnings.warn('synthetic collection warning')\n",
                         "raise RuntimeError('synthetic collection error')\n"):
            fixture.write_text(preamble + source)
            failed, _ = self.invoke_plugin(approved, "execution")
            self.assertNotEqual(failed.returncode, 0)
            self.assertFalse(marker.exists())
        fixture.write_text(source)
        (self.root / "late-enable").touch()
        late, ledger = self.invoke_plugin(approved, "execution")
        self.assertNotEqual(late.returncode, 0)
        self.assertIn(["late_registration", "synthetic-late"], ledger["problems"])
        self.assertFalse(marker.exists())
        (self.root / "late-enable").unlink()
        result, ledger = self.invoke_plugin(approved, "execution")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual([event[1] for event in ledger["events"]],
                         ["start", "setup", "call", "teardown", "finish"] * len(order))
        self.assertTrue(all(event[2] for event in ledger["events"]))
        self.assertEqual(ledger["configuration"], ledger["final_configuration"])
        self.assertEqual(marker.read_text(), "first second")

        (self.root / "invalid-enable").touch()
        invalid, outcomes = self.invoke_plugin(approved, "execution")
        for summary in (b"1 skipped", b"1 xfailed", b"1 xpassed"):
            self.assertIn(summary, invalid.stdout)
        for test in ("test_skip", "test_xfail", "test_xpass"):
            self.assertTrue(any(event[0].endswith(f"::{test}") and event[1] == "call"
                                and event[2] is False for event in outcomes["events"]))
        with self.assertRaises(RuntimeError):
            RUNNER["ledger"](Path(approved["ledger"]), approved, "execution", order)



if __name__ == "__main__":
    unittest.main()
