"""Verify the intake boundary offline, before real archive acquisition."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import io
import lzma
from pathlib import Path
import urllib.request
from zipfile import ZipFile

import pytest


ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "requirements/locks/bookworm-runtime-amd64"


def digest(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def snapshot(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import verify_debian_snapshot as verifier

    manifest, targets, files = verifier.load_policy(POLICY)
    rows = []
    for staged, (package, arch) in files.items():
        version = targets[package, arch][1]
        basename = f"{package}_{version.split(':', 1)[-1]}_{arch}.deb"
        rows.append(f"Package: {package}\nArchitecture: {arch}\nVersion: {version}\n"
                    f"Size: 1234\nSHA256: {manifest[staged]}\nFilename: pool/updates/main/a/a/{basename}\n")
    keyring = tmp_path / "keyring.gpg"
    keyring.write_bytes(b"synthetic pinned keyring")
    inrelease = tmp_path / "InRelease"
    inrelease.write_bytes(b"synthetic pinned envelope")
    index = tmp_path / "Packages.xz"
    signed_name = "main/binary-amd64/Packages.xz"

    def set_rows(data):
        compressed = lzma.compress(data.encode())
        index.write_bytes(compressed)
        cleartext = (
            "Origin: Debian\nSuite: oldstable-security\nCodename: bookworm-security\n"
            "Architectures: amd64 all\nComponents: main\n"
            "Date: Tue, 02 Jan 2024 00:00:00 UTC\nValid-Until: Fri, 05 Jan 2024 00:00:00 UTC\n"
            f"SHA256:\n {digest(compressed)} {len(compressed)} {signed_name}\n"
        ).encode()
        monkeypatch.setattr(verifier, "signature", lambda *args: (
            cleartext, datetime(2024, 1, 2, tzinfo=timezone.utc),
        ))

    set_rows("\n".join(rows))
    args = argparse.Namespace(policy=POLICY, historical_at="20240103T000000Z",
                              inrelease=inrelease, inrelease_sha256=digest(inrelease.read_bytes()),
                              keyring=keyring, keyring_sha256=digest(keyring.read_bytes()),
                              signer="A" * 40, suite="oldstable-security", index=[(signed_name, str(index))])
    return verifier, args, index, rows, set_rows


def test_snapshot_binds_all_16_archives_and_preserves_epoch(snapshot):
    verifier, args, *_ = snapshot
    result = verifier.verify(args)
    assert len(result["archives"]) == 16
    entry = result["archives"]["bsdutils_1%3a2.38.1-5+deb12u4_amd64.deb"]
    assert entry["version"] == "1:2.38.1-5+deb12u4"
    assert entry["pool_path"].endswith("/bsdutils_2.38.1-5+deb12u4_amd64.deb")
    assert result["historical_validity"]


@pytest.mark.parametrize("kind", ["index", "keyring", "envelope", "freshness", "suite", "symlink"])
def test_snapshot_refuses_untrusted_inputs(snapshot, kind):
    verifier, args, index, *_ = snapshot
    if kind == "index":
        index.write_bytes(index.read_bytes()[:-1] + b"\0")
    elif kind == "keyring":
        args.keyring_sha256 = "0" * 64
    elif kind == "envelope":
        args.inrelease_sha256 = "0" * 64
    elif kind == "freshness":
        args.historical_at = "20240106T000000Z"
    elif kind == "suite":
        args.suite = "stable"
    else:
        alias = index.with_name("alias.xz")
        alias.symlink_to(index)
        args.index = [(args.index[0][0], str(alias))]
    with pytest.raises((OSError, ValueError)):
        verifier.verify(args)


@pytest.mark.parametrize("kind", ["missing", "duplicate", "pool", "hash", "version", "size"])
def test_snapshot_rejects_signed_records_that_disagree_with_policy(snapshot, kind):
    verifier, args, _, rows, set_rows = snapshot
    if kind == "missing":
        rows.pop()
    elif kind == "duplicate":
        rows.append(rows[0])
    elif kind == "pool":
        rows[0] = rows[0].replace("pool/updates/main/a/a/", "pool/updates/main/../a/")
    elif kind == "hash":
        start = rows[0].index("SHA256: ") + len("SHA256: ")
        rows[0] = rows[0][:start] + "0" * 64 + rows[0][start + 64:]
    elif kind == "version":
        rows[0] = rows[0].replace("\nVersion: ", "\nVersion: 999")
    else:
        rows[0] = rows[0].replace("Size: 1234", "Size: 0")
    set_rows("\n".join(rows))
    with pytest.raises(ValueError):
        verifier.verify(args)


@pytest.fixture
def archive(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import acquire_p04_archives as intake

    content = b"synthetic wheel"
    row = {"name": "demo-1-py3-none-any.whl", "size": len(content), "sha256": digest(content),
           "url": "https://files.pythonhosted.org/packages/demo-1-py3-none-any.whl"}
    return intake, row, content


def test_exact_plan_refuses_wrong_origin_redirect_and_total(archive):
    intake, row, content = archive
    plan = {"schema": 1, "files": [row]}
    assert intake.plan_entries(plan, len(content)) == ([row], len(content))
    with pytest.raises(ValueError, match="invalid or duplicate"):
        intake.plan_entries(plan, len(content) - 1)
    with pytest.raises(ValueError, match="redirect"):
        intake.NoRedirect().redirect_request(urllib.request.Request(row["url"]), None, 301, "", {},
                                             "https://example.org/archive")
    row["url"] = row["url"].replace("files.pythonhosted.org", "files.pythonhosted.org.example.org")
    with pytest.raises(ValueError, match="approved origin"):
        intake.plan_entries(plan, len(content))


@pytest.mark.parametrize("kind", ["exact", "short", "extra", "wrong_hash", "length"])
def test_download_writes_only_exact_archives(archive, tmp_path, monkeypatch, kind):
    intake, row, content = archive
    monkeypatch.setattr(intake, "RESERVE", 0)
    received = {"short": content[:-1], "extra": content + b"!", "wrong_hash": b"x" * len(content)}.get(kind, content)

    class Response(io.BytesIO):
        status = 200
        headers = {"Content-Length": str(len(content) + (kind == "length"))}

        def geturl(self):
            return row["url"]

    class Opener:
        def open(self, request, timeout):
            assert request.full_url == row["url"]
            return Response(received)

    output = tmp_path / row["name"]
    if kind == "exact":
        assert intake.fetch(Opener(), row, tmp_path)["sha256"] == digest(content)
        assert output.read_bytes() == content
        with pytest.raises(FileExistsError):
            intake.fetch(Opener(), row, tmp_path)
        assert output.read_bytes() == content
    else:
        with pytest.raises(ValueError):
            intake.fetch(Opener(), row, tmp_path)
        assert not output.exists()


@pytest.mark.parametrize(("fault", "error"), [
    (None, None),
    ("digest", "wheel RECORD digest differs"),
    ("size", "invalid wheel RECORD hash or size"),
    ("path", "unsafe, duplicate or symlinked wheel member"),
    ("omitted", "wheel RECORD does not cover every archive member"),
    ("record", "wheel RECORD must not hash itself"),
])
def test_wheelhouse_verifies_archive_record(tmp_path, monkeypatch, fault, error):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    from verify_supply_chain import verify_wheels

    wheel = tmp_path / "demo-1-py3-none-any.whl"
    metadata = "demo-1.dist-info/METADATA"
    record = "demo-1.dist-info/RECORD"
    payload = "../demo.py" if fault == "path" else "demo.py"
    files = {metadata: b"Name: demo\nVersion: 1\n", payload: b"data"}
    rows = []
    for path, content in files.items():
        if path == payload and fault == "omitted":
            continue
        hashed = b"evil" if path == payload and fault == "digest" else content
        size = len(content) + (path == payload and fault == "size")
        pin = base64.urlsafe_b64encode(hashlib.sha256(hashed).digest()).decode().rstrip("=")
        rows.append(f"{path},sha256={pin},{size}")
    rows.append(record + (",sha256=bad,1" if fault == "record" else ",,"))
    with ZipFile(wheel, "w") as archive:
        for path, content in files.items():
            archive.writestr(path, content)
        archive.writestr(record, "\n".join(rows))
    packages = {"demo": {"version": "1", "filename": wheel.name, "sha256": digest(wheel.read_bytes())}}
    if error is None:
        verify_wheels(tmp_path, packages)
        from stage_verified_wheels import PROFILES, stage

        depot = tmp_path / "depot"
        depot.mkdir()
        wheel.rename(depot / wheel.name)
        locks = tmp_path / "locks"
        locks.mkdir()
        for profile in PROFILES:
            (locks / f"{profile}.lock").write_text(f"demo==1 --hash=sha256:{packages['demo']['sha256']}\n")
        stage(locks, depot, tmp_path / "staged", flat_depot=True)
        assert all((tmp_path / "staged" / profile / "wheels" / wheel.name).is_file() for profile in PROFILES)
    else:
        with pytest.raises(ValueError, match=error):
            verify_wheels(tmp_path, packages)
