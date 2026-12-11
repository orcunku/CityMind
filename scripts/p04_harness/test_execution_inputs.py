"""Host-only contracts for authenticated C2 inputs. Uses no namespace workload."""

from copy import deepcopy
import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
RUNNER = runpy.run_path(str(HERE / "runner.py"))
INPUTS = runpy.run_path(str(HERE / "execution_inputs.py"))
PIN = "1" * 64


def valid_release():
    return {
        "schema": 2, "purpose": "qualification", "expires_unix": 200,
        "output": "/home/codespace/non-authorizing-test", "qualification_seconds": 150,
        "code": {name: PIN for name in RUNNER["CODE_NAMES"]},
        "execution": {"inventory_schema": 2, "inventory_sha256": PIN,
                      "network_preflight_sha256": PIN, "historical_helper_sha256": PIN},
        "checkout": {"branch": "test", "head": "a" * 40, "tree": "b" * 40, "tracked_count": 1,
                     "index": PIN, "tracked_sha256": PIN, "ignored_sha256": PIN, "status": []},
    }


class ExecutionInputs(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="citymind-execution-contract.")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_release_schema_rejects_missing_stale_and_conflicting_fields(self):
        doc = valid_release()
        RUNNER["validate_release"](doc, 1)
        for changes in ({"schema": 1}, {"schema": True}, {"purpose": "fixtures"},
                        {"expires_unix": 1}, {"qualification_seconds": 151},
                        {"output": "/home/codespace/../changed"}, {"execution": {}},
                        {"checkout": {}}, {"code": {}}, {"extra": "ambiguous"}):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                RUNNER["validate_release"]({**doc, **changes}, 1)
        with self.assertRaisesRegex(RuntimeError, "duplicate JSON key"):
            RUNNER["decode"](b'{"schema":2,"schema":1}')
        with self.assertRaisesRegex(ValueError, "unsupported JSON number"):
            RUNNER["decode"](b'{"expires_unix": Infinity}')

    def test_source_pins_and_sealed_snapshots(self):
        source = self.root / "runner.py"
        source.write_bytes(b"approved source")
        pin = hashlib.sha256(source.read_bytes()).hexdigest()
        payload = RUNNER["verified_bytes"](source, pin)
        fd = RUNNER["sealed_source"]("control-contract", payload)
        try:
            source.write_bytes(b"substituted source")
            with self.assertRaisesRegex(RuntimeError, "source digest mismatch"):
                RUNNER["verified_bytes"](source, pin)
            with self.assertRaises(OSError):
                os.pwrite(fd, b"wrong", 0)
            for _ in range(2):
                self.assertEqual(os.pread(fd, len(payload), 0), payload)
        finally:
            os.close(fd)

    def test_stable_identity_captures_metadata_and_loader_alias(self):
        library = self.root / "library"
        library.mkdir()
        target = library / "loader"
        target.write_bytes(b"native artifact")
        alias = self.root / "interp"
        alias.symlink_to(target)
        def snapshot():
            state = INPUTS["Inventory"](time.monotonic() + 3, (self.root,))
            self.assertEqual(state.follow(alias), target)
            return state.rows
        before = snapshot()
        self.assertEqual(before, snapshot())
        self.assertEqual(before[str(alias)]["target"], str(target))
        target.chmod(0o600)
        self.assertNotEqual(before, snapshot())
        target.write_bytes(b"changed native artifact")
        self.assertNotEqual(before[str(target)]["sha256"], snapshot()[str(target)]["sha256"])
        target.unlink()
        target.symlink_to("/usr/bin/python3")
        with self.assertRaisesRegex(ValueError, "outside bound roots"):
            snapshot()

    def test_successor_snapshot_binds_source_bytes_and_rejects_extra_files(self):
        for attribute in ("system.posix_acl_access", "system.posix_acl_default"):
            if attribute in os.listxattr(self.root):
                os.removexattr(self.root, attribute)

        def git(*args):
            subprocess.run(["/usr/bin/git", "-C", str(self.root), *args],
                           env=RUNNER["BOOT_ENV"], check=True, capture_output=True)

        git("init", "-q")
        source = self.root / "example.txt"
        source.write_bytes(b"approved\n")
        git("add", "example.txt")
        git("-c", "user.name=Test", "-c", "user.email=test@localhost", "commit", "-qm", "test")
        snapshot = INPUTS["successor_identity"]
        actual = snapshot(self.root, time.monotonic() + 3)
        manifest = hashlib.sha256(source.read_bytes()).hexdigest() + "  example.txt\n"
        self.assertEqual(actual["manifest_sha256"], hashlib.sha256(manifest.encode()).hexdigest())
        self.assertEqual(actual["tracked_count"], 1)
        (self.root / "extra").touch()
        with self.assertRaisesRegex(ValueError, "drift or extra files"):
            snapshot(self.root, time.monotonic() + 3)

    def test_preload_and_nofollow_reject_unsafe_host_fixtures(self):
        preload = self.root / "ld.so.preload"
        INPUTS["absence"](preload)
        preload.symlink_to("/dev/null")
        with self.assertRaisesRegex(ValueError, "required absent"):
            INPUTS["absence"](preload)
        real = self.root / "real"
        real.mkdir()
        (real / "helper").write_bytes(b"helper")
        alias = self.root / "alias"
        alias.symlink_to(real)
        with self.assertRaises(OSError):
            RUNNER["bounded_read"](alias / "helper", 100)
        with self.assertRaises(OSError):
            INPUTS["read_config"](alias / "helper")

    def test_execution_gate_rejects_role_and_inventory_mismatches(self):
        expected = {"schema": 2, "roles": {"import_roots": ["/approved"], "mount_sources": ["/mount"]},
                    "entries": {"interpreter": "python", "native": "library"}}
        doc = valid_release()
        doc["execution"]["inventory_sha256"] = RUNNER["sha"](INPUTS["encode"](expected))
        fixture = types.SimpleNamespace(PREPARATION=self.root / "helper", PREPARATION_SHA=PIN,
                                        READONLY_SOURCES=("/mount",),
                                        checked_module=lambda *args: object(),
                                        checkout=lambda *args: ({}, doc["checkout"]))
        verification = RUNNER["verify_execution"]
        with patch.dict(verification.__globals__, {
                "verified_bytes": lambda *args: b"mock verified helper",
                "verified_module": lambda *args: types.SimpleNamespace(
                    inventory=lambda *args: observed, encode=INPUTS["encode"], require_resolved=lambda _: None),
        }), patch.dict(os.environ, RUNNER["BOOT_ENV"], clear=True):
            observed = expected
            self.assertEqual(verification(doc, time.monotonic() + 3, fixture), doc["execution"])
            for area, key in (("roles", "import_roots"), ("entries", "interpreter"), ("entries", "native")):
                observed = deepcopy(expected)
                observed[area][key] = "substitute"
                with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "inventory drift"):
                    verification(doc, time.monotonic() + 3, fixture)
            with patch.dict(os.environ, {"LD_PRELOAD": "/unexpected"}):
                with self.assertRaisesRegex(RuntimeError, "launch environment"):
                    verification(doc, time.monotonic() + 3, fixture)
        with patch.dict(os.environ, RUNNER["BOOT_ENV"], clear=True):
            fixture.PREPARATION_SHA = "2" * 64
            with self.assertRaisesRegex(RuntimeError, "historical helper differs"):
                verification(doc, time.monotonic() + 3, fixture)

    def test_mismatched_receipt_fails_before_observations(self):
        fixture = valid_release()
        fixture.update(qualification_receipt="/usr/bin/true", qualification_release_sha256=PIN)
        receipt = {"schema": 2, "code": fixture["code"], "execution": {**fixture["execution"],
                  "inventory_sha256": "2" * 64}, "checkout": fixture["checkout"],
                   "qualification_release_sha256": PIN, "result": "PASS"}
        raw = RUNNER["encode"](receipt)
        fixture["qualification_sha256"] = RUNNER["sha"](raw)
        paths = []
        def read(path, limit):
            paths.append(path)
            return raw, types.SimpleNamespace(st_mode=0o600, st_uid=os.getuid())
        verification = RUNNER["verify_qualification"]
        with patch.dict(verification.__globals__, {"bounded_read": read}):
            with self.assertRaisesRegex(RuntimeError, "incomplete or used different code"):
                verification(fixture)
        self.assertEqual(paths, [Path("/usr/bin/true")])

    def test_missing_elf_edge_is_a_blocker(self):
        complete = {"native": {"payload": {"candidates": {"lib.so": ["/bound/lib.so"]}}}}
        INPUTS["require_resolved"](complete)
        complete["native"]["payload"]["candidates"]["lib.so"] = []
        with self.assertRaisesRegex(ValueError, "unresolved native dependency"):
            INPUTS["require_resolved"](complete)

    def test_owner_bootstrap_rejects_unpinned_runner_without_dispatch(self):
        source = self.root / "runner.py"
        marker = self.root / "dispatch"
        source.write_text(f"from pathlib import Path\nPath({str(marker)!r}).touch()\n")
        invocation = [sys.executable, "-ISB", str(HERE / "launch_verified.py"), str(source)]
        bad = subprocess.run([*invocation, PIN, "observe"], env=RUNNER["BOOT_ENV"],
                             timeout=5, capture_output=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn(b"authentication failed", bad.stderr)
        self.assertFalse(marker.exists())
        good = subprocess.run([*invocation, hashlib.sha256(source.read_bytes()).hexdigest(), "observe"],
                              env=RUNNER["BOOT_ENV"], timeout=5, capture_output=True)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertTrue(marker.exists())


if __name__ == "__main__":
    unittest.main()
