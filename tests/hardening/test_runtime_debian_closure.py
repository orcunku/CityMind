"""Offline checks for the verified Debian closure with synthetic archive metadata."""

import hashlib
import os
import tempfile
from pathlib import Path
import runpy
import subprocess

import pytest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts/install_runtime_debian.py"
CHECK = runpy.run_path(str(SCRIPT))


@pytest.fixture
def closure(tmp_path, monkeypatch):
    policy = tmp_path / "policy"
    archives = tmp_path / "archives"
    policy.mkdir()
    archives.mkdir(mode=0o700)
    targets = []
    hashes = []
    for index in range(16):
        name = f"synthetic-{index}"
        path = archives / f"{name}_2_amd64.deb"
        path.write_text(name)
        path.chmod(0o600)
        hashes.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
        targets.append(f"{name}\t1\t2")
    pins = {}
    for filename, rows in (("fixed-targets.tsv", targets), ("deb-closure.sha256", hashes)):
        payload = ("\n".join(rows) + "\n").encode()
        (policy / filename).write_bytes(payload)
        pins[filename] = hashlib.sha256(payload).hexdigest()
    verify = CHECK["verify"]
    monkeypatch.setitem(verify.__globals__, "POLICY", pins)

    def stage():
        with tempfile.TemporaryDirectory(dir=tmp_path) as directory:
            return verify(policy, archives, Path(directory))
    return policy, archives, stage


def test_closure_checks_inventory_before_metadata(closure, monkeypatch):
    policy, archives, verify = closure
    checked = []

    def metadata(argv, **kwargs):
        name = Path(argv[2]).stem.split("_")[0]
        checked.append(name)
        return f"Package: {name}\nVersion: 2\nArchitecture: amd64\n"

    monkeypatch.setattr(subprocess, "check_output", metadata)
    targets, paths = verify()
    assert len(targets) == len(paths) == len(checked) == 16

    checked.clear()
    (archives / "extra.deb").touch()
    with pytest.raises(ValueError, match="inventory differs"):
        verify()
    assert checked == []


@pytest.mark.parametrize(("change", "error"), [
    ("bytes", "digest mismatch"),
    ("symlink", "regular file"),
    ("metadata", "Unexpected Debian package"),
    ("policy", "policy digest changed"),
    ("hardlink", "single-link regular file"),
    ("fifo", "regular file"),
    ("shared", "private directory"),
    ("malformed", "Malformed Debian control fields"),
    ("duplicate", "Malformed Debian control fields"),
])
def test_closure_fails_closed(closure, monkeypatch, change, error):
    policy, archives, verify = closure
    path = archives / "synthetic-0_2_amd64.deb"
    if change == "bytes":
        path.write_text("changed")
    elif change == "symlink":
        target = archives.parent / "copy"
        path.rename(target)
        path.symlink_to(target)
    elif change == "hardlink":
        os.link(path, archives.parent / "alias")
    elif change == "fifo":
        path.unlink()
        os.mkfifo(path)
    elif change == "shared":
        archives.chmod(0o770)
    elif change == "policy":
        (policy / "fixed-targets.tsv").write_text("changed")

    fields = {
        "malformed": "Package synthetic-0",
        "duplicate": "Package: synthetic-0\nPackage: synthetic-0",
    }.get(change, "Package: synthetic-0\nVersion: 3\nArchitecture: amd64")
    monkeypatch.setattr(subprocess, "check_output", lambda *args, **kwargs: fields)
    with pytest.raises(ValueError, match=error):
        verify()


def test_installer_rejects_unexpected_base_without_running_apt(monkeypatch, tmp_path):
    install = CHECK["install"]
    monkeypatch.setattr(install.__globals__["os"], "geteuid", lambda: 0)
    monkeypatch.setitem(install.__globals__, "installed_inventory",
                        lambda: {("fixture", "amd64"): ("install ok installed", "unexpected")})
    monkeypatch.setattr(install.__globals__["subprocess"], "run",
                        lambda *args, **kwargs: pytest.fail("APT must not run after base drift"))
    with pytest.raises(ValueError, match="base version mismatch"):
        install({("fixture", "amd64"): ("1", "2")}, [Path("/fixture.deb")], tmp_path)


@pytest.mark.parametrize("unrelated_drift", [False, True])
def test_installer_checks_result_and_uses_local_no_download_mode(monkeypatch, unrelated_drift, tmp_path):
    install = CHECK["install"]
    monkeypatch.setattr(install.__globals__["os"], "geteuid", lambda: 0)
    snapshots = iter((
        {("fixture", "amd64"): ("install ok installed", "1"), ("other", "all"): ("install ok installed", "1")},
        {("fixture", "amd64"): ("install ok installed", "2"), ("other", "all"): ("deinstall ok config-files" if unrelated_drift else "install ok installed", "1")},
    ))
    monkeypatch.setitem(install.__globals__, "installed_inventory", lambda: next(snapshots))
    calls = []
    monkeypatch.setattr(install.__globals__["subprocess"], "run",
                        lambda argv, **kwargs: calls.append((argv, kwargs)))
    monkeypatch.setattr(subprocess, "check_output", lambda *args, **kwargs: "")
    targets = {("fixture", "amd64"): ("1", "2")}
    if unrelated_drift:
        with pytest.raises(ValueError, match="Installed Debian inventory differs"):
            install(targets, [Path("/fixture.deb")], tmp_path)
    else:
        install(targets, [Path("/fixture.deb")], tmp_path)
    (argv, options), = calls
    assert "--no-download" in argv and "--no-remove" in argv
    assert argv[-2:] == ["install", "/fixture.deb"]
    assert options["check"]
    config = Path(options["env"]["APT_CONFIG"]).read_text()
    assert 'Dir::Etc::parts "/dev/null"' in config
    assert 'Dir::Etc::sourceparts "/dev/null"' in config
    assert list((tmp_path / "cache/archives").iterdir()) == [tmp_path / "cache/archives/partial"]


POLICY_DIR = SCRIPT.parents[1] / "requirements/locks/bookworm-runtime-amd64"


def read_committed_policy(filename):
    return (POLICY_DIR / filename).read_text(encoding="ascii").splitlines()


def test_committed_policy_matches_archive_names_and_debian_order():
    for filename, pin in CHECK["POLICY"].items():
        assert CHECK["digest"](POLICY_DIR / filename) == pin

    rows = [row.split("\t") for row in read_committed_policy("fixed-targets.tsv")]
    assert len(rows) == len({name for name, _, _ in rows}) == 16
    expected = []
    for name, before, after in rows:
        arch = "all" if name == "libpam-runtime" else "amd64"
        expected.append(f"{name}_{after.replace(':', '%3a')}_{arch}.deb")
        subprocess.run(["/usr/bin/dpkg", "--compare-versions", after, "gt", before],
                       check=True)
    actual = [row.split("  ", 1)[1] for row in read_committed_policy("deb-closure.sha256")]
    assert sorted(actual) == sorted(expected)


@pytest.mark.parametrize(("package", "version", "arch", "accepted"), [
    ("bsdutils", "1:2.38.1-5+deb12u4", "amd64", True),
    ("bsdutils", "2.38.1-5+deb12u4", "amd64", False),
    ("unexpected", "1:2.38.1-5+deb12u4", "amd64", False),
    ("bsdutils", "1:2.38.1-5+deb12u4", "arm64", False),
])
def test_committed_policy_checks_archive_identity(
    tmp_path, monkeypatch, package, version, arch, accepted,
):
    # Exercise the real policy pins with stand-ins for archive bytes and control fields.
    archives = tmp_path / "archives"
    staged = tmp_path / "staged"
    archives.mkdir(mode=0o700)
    staged.mkdir()
    pins = {}
    for row in read_committed_policy("deb-closure.sha256"):
        pin, filename = row.split("  ", 1)
        pins[filename] = pin
        (archives / filename).touch(mode=0o600)

    def control_fields(argv, **kwargs):
        name, encoded_version, architecture = Path(argv[2]).stem.split("_")
        if name == "bsdutils":
            name, encoded_version, architecture = package, version, arch
        return (f"Package: {name}\nVersion: {encoded_version.replace('%3a', ':')}\n"
                f"Architecture: {architecture}\n")

    verify = CHECK["verify"]
    monkeypatch.setitem(verify.__globals__, "digest", lambda path: pins[path.name])
    monkeypatch.setattr(subprocess, "check_output", control_fields)
    if accepted:
        targets, paths = verify(POLICY_DIR, archives, staged)
        assert targets["bsdutils", "amd64"] == ("1:2.38.1-5+deb12u3", version)
        assert ("libpam-runtime", "all") in targets
        assert len(paths) == 16
    else:
        with pytest.raises(ValueError, match=r"Unexpected Debian package.*bsdutils_"):
            verify(POLICY_DIR, archives, staged)
