"""Fail-closed contracts for the bounded qualification controller."""

import errno
import os
from pathlib import Path
import runpy
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest


HERE = Path(__file__).resolve().parents[2] / "scripts/p04_harness"
KERNEL = runpy.run_path(str(HERE / "containment.py"))
RUNNER = runpy.run_path(str(HERE / "runner.py"))


def test_scratch_requires_exact_caps_and_private_mount(tmp_path, monkeypatch):
    fd = os.open(tmp_path, os.O_DIRECTORY)
    counters = SimpleNamespace(f_frsize=4096, f_blocks=12288, f_bfree=12286, f_bavail=12286,
                               f_files=4096, f_ffree=4080)
    try:
        monkeypatch.setattr(os, "fstatvfs", lambda _: counters)
        info = os.fstat(fd)
        dev = f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"
        line = f"19 10 {dev} / /tmp rw,nodev,nosuid,noexec - tmpfs tmpfs rw"
        verify = KERNEL["verify_scratch"]
        assert verify(fd, [line], 19) == {"bytes": 8192, "inodes": 16}
        with pytest.raises(RuntimeError, match="identity or propagation"):
            verify(fd, [line.replace(" - ", " shared:9 - ")], 19)
        counters.f_files += 1
        with pytest.raises(RuntimeError, match="counters differ"):
            verify(fd, [line], 19)
    finally:
        os.close(fd)


def test_phase_group_fails_on_limit_event_and_configuration_drift(tmp_path):
    group_type = KERNEL["PhaseGroup"]
    group = object.__new__(group_type)
    group.path = tmp_path
    for entry, value in group.limits().items():
        (tmp_path / entry).write_text(value)
    (tmp_path / "memory.events").write_text("max 0\noom 0\noom_kill 0\n")
    (tmp_path / "pids.events").write_text("max 0\n")
    (tmp_path / "cgroup.procs").write_text("101\n102\n")
    group.initial = group.events()
    assert group.observe((101, 102)) == group.initial
    with pytest.raises(RuntimeError, match="membership"):
        group.observe((101,))
    (tmp_path / "pids.events").write_text("max 1\n")
    with pytest.raises(RuntimeError, match="resource limit"):
        group.observe()
    assert group.observe(require_success=False)["pids.max"] == 1
    (tmp_path / "memory.swap.max").write_text("max")
    with pytest.raises(RuntimeError, match="limits changed"):
        group.observe(require_success=False)


def test_evidence_overflow_refuses_publication(tmp_path):
    publish = RUNNER["publish"]
    with patch.dict(publish.__globals__, {"EVIDENCE_ROOT": tmp_path, "EVIDENCE_BYTES": 4096}):
        with pytest.raises(RuntimeError, match="evidence storage limit"):
            publish(tmp_path / "result", b"bounded")
    assert list(tmp_path.iterdir()) == []


def test_pinned_scratch_read_refuses_intermediate_symlink(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "marker").touch()
    (root / "shortcut").symlink_to(tmp_path, target_is_directory=True)
    fd = os.open(root, os.O_DIRECTORY)
    try:
        with pytest.raises(OSError):
            RUNNER["bounded_read"]("shortcut/marker", 128, root_fd=fd)
        with pytest.raises(OSError):
            RUNNER["regular_marker"](root, "shortcut/marker", root_fd=fd)
    finally:
        os.close(fd)


def test_opaque_mapping_requires_verified_route_and_expected_errno(tmp_path, monkeypatch):
    fd = os.open(tmp_path, os.O_DIRECTORY)
    (tmp_path / "maps").write_text("1000-2000 rw-s 00000000 00:2a 123 /tmp/demo (deleted)\n")
    device = os.makedev(0, 42)
    account = RUNNER["account_deleted_mappings"]
    original = os.stat

    def denied(path, *args, **kwargs):
        if str(path).startswith("map_files/"):
            raise PermissionError(errno.EACCES, "mapping access blocked")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", denied)
    try:
        with pytest.raises(RuntimeError, match="unobservable"):
            account(1, device, time.monotonic() + 1, {}, set(), lambda _: None, process_fd=fd)
        opaque = set()
        account(1, device, time.monotonic() + 1, {}, set(), lambda _: None, process_fd=fd, opaque=opaque)
        assert opaque == {(device, 123)}
    finally:
        os.close(fd)


def test_private_usr_topology_is_closed():
    check = KERNEL["locked_init"]
    row = "42 1 8:1 /usr/libexec/docker/docker-init /usr/sbin/docker-init ro,nosuid,nodev - ext4 /dev/root rw"
    assert not check([])
    assert check([row])
    for mounts in ([row, row], [row.replace("ro,", "rw,")], [row.replace("ro,", "root,")],
                   [row.replace("sbin", "bin")], [row.replace("libexec", "local")],
                   [row.replace(" - ", " shared:3 - ")]):
        with pytest.raises(RuntimeError, match="unexpected /usr"):
            check(mounts)
