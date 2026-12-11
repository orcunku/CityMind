"""Offline checks for the verified Debian closure with synthetic archive metadata."""

import hashlib
from pathlib import Path
import runpy

import pytest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts/install_runtime_debian.py"
CHECK = runpy.run_path(str(SCRIPT))


@pytest.fixture
def closure(tmp_path, monkeypatch):
    policy = tmp_path / "policy"
    archives = tmp_path / "archives"
    policy.mkdir()
    archives.mkdir()
    targets = []
    hashes = []
    for index in range(16):
        name = f"synthetic-{index}"
        path = archives / f"{name}.deb"
        path.write_text(name)
        hashes.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
        targets.append(f"{name}\t1\t2")
    pins = {}
    for filename, rows in (("fixed-targets.tsv", targets), ("deb-closure.sha256", hashes)):
        payload = ("\n".join(rows) + "\n").encode()
        (policy / filename).write_bytes(payload)
        pins[filename] = hashlib.sha256(payload).hexdigest()
    verify = CHECK["verify"]
    monkeypatch.setitem(verify.__globals__, "POLICY", pins)
    return policy, archives, verify


def test_closure_checks_inventory_before_metadata(closure, monkeypatch):
    policy, archives, verify = closure
    checked = []

    def metadata(argv, **kwargs):
        name = Path(argv[2]).stem
        checked.append(name)
        return f"Package: {name}\nVersion: 2\nArchitecture: amd64\n"

    monkeypatch.setattr(verify.__globals__["subprocess"], "check_output", metadata)
    targets, paths = verify(policy, archives)
    assert len(targets) == len(paths) == len(checked) == 16

    checked.clear()
    (archives / "extra.deb").touch()
    with pytest.raises(ValueError, match="inventory differs"):
        verify(policy, archives)
    assert checked == []


@pytest.mark.parametrize(("change", "error"), [
    ("bytes", "digest mismatch"),
    ("symlink", "regular file"),
    ("metadata", "Unexpected Debian package"),
    ("policy", "policy digest changed"),
])
def test_closure_fails_closed(closure, monkeypatch, change, error):
    policy, archives, verify = closure
    path = archives / "synthetic-0.deb"
    if change == "bytes":
        path.write_text("changed")
    elif change == "symlink":
        target = archives.parent / "copy"
        path.rename(target)
        path.symlink_to(target)
    elif change == "policy":
        (policy / "fixed-targets.tsv").write_text("changed")

    monkeypatch.setattr(verify.__globals__["subprocess"], "check_output",
                        lambda *args, **kwargs: "Package: synthetic-0\nVersion: 3\nArchitecture: amd64\n")
    with pytest.raises(ValueError, match=error):
        verify(policy, archives)


def test_installer_rejects_unexpected_base_without_running_apt(monkeypatch):
    install = CHECK["install"]
    monkeypatch.setattr(install.__globals__["os"], "geteuid", lambda: 0)
    monkeypatch.setitem(install.__globals__, "installed_inventory",
                        lambda: {("fixture", "amd64"): "unexpected"})
    monkeypatch.setattr(install.__globals__["subprocess"], "run",
                        lambda *args, **kwargs: pytest.fail("APT must not run after base drift"))
    with pytest.raises(ValueError, match="base version mismatch"):
        install({("fixture", "amd64"): ("1", "2")}, [Path("/fixture.deb")])


@pytest.mark.parametrize("unrelated_drift", [False, True])
def test_installer_checks_result_and_uses_local_no_download_mode(monkeypatch, unrelated_drift):
    install = CHECK["install"]
    monkeypatch.setattr(install.__globals__["os"], "geteuid", lambda: 0)
    snapshots = iter((
        {("fixture", "amd64"): "1", ("other", "all"): "1"},
        {("fixture", "amd64"): "2", ("other", "all"): "2" if unrelated_drift else "1"},
    ))
    monkeypatch.setitem(install.__globals__, "installed_inventory", lambda: next(snapshots))
    calls = []
    monkeypatch.setattr(install.__globals__["subprocess"], "run",
                        lambda argv, **kwargs: calls.append((argv, kwargs)))
    targets = {("fixture", "amd64"): ("1", "2")}
    if unrelated_drift:
        with pytest.raises(ValueError, match="Installed Debian inventory differs"):
            install(targets, [Path("/fixture.deb")])
    else:
        install(targets, [Path("/fixture.deb")])
    (argv, options), = calls
    assert "--no-download" in argv and "--no-remove" in argv
    assert argv[-2:] == ["install", "/fixture.deb"]
    assert options["check"]
