"""Exercise build and regression evidence admission without network access."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
from urllib.request import Request
from xml.etree.ElementTree import ParseError

import pytest


SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
ACQUIRE = runpy.run_path(str(SCRIPTS / "acquire_verified_base.py"))
REGRESSION = runpy.run_path(str(SCRIPTS / "ci_offline_regression.py"))


def redirect(source, target):
    request = Request(source, headers={"Authorization": "Bearer synthetic"})
    return ACQUIRE["DockerRedirect"]().redirect_request(request, None, 307, "", {}, target)


def test_docker_blob_redirect_drops_authorization():
    source = ACQUIRE["REGISTRY"] + "/blobs/sha256:" + "a" * 64
    target = "https://production.cloudfront.docker.com/blob?signature=synthetic"
    redirected = redirect(source, target)
    assert redirected.full_url == target
    assert not redirected.has_header("Authorization")


@pytest.mark.parametrize("target", [
    "http://production.cloudfront.docker.com/blob",
    "https://production.cloudfront.docker.com.example.org/blob",
    "https://user@production.cloudfront.docker.com/blob",
    "https://production.cloudfront.docker.com:443/blob",
    "file:///tmp/archive",
])
def test_docker_blob_redirect_rejects_unapproved_origin(target):
    source = ACQUIRE["REGISTRY"] + "/blobs/sha256:" + "a" * 64
    with pytest.raises(ValueError, match="unapproved base acquisition origin"):
        redirect(source, target)


def test_manifest_cannot_redirect_even_to_blob_cdn():
    source = ACQUIRE["REGISTRY"] + "/manifests/sha256:" + "a" * 64
    with pytest.raises(ValueError, match="outside the approved Docker blob route"):
        redirect(source, "https://production.cloudfront.docker.com/blob")


def test_junit_accepts_regular_xml_and_rejects_doctype(tmp_path, monkeypatch):
    verify = REGRESSION["verify_junit"]
    monkeypatch.setitem(verify.__globals__, "EXPECTED_COUNT", 1)
    path = tmp_path / "junit.xml"
    document = '<?xml version="1.0"?><testsuites><testsuite><testcase name="pass"/></testsuite></testsuites>'
    path.write_text(document)
    verify(path)
    path.write_text(document.replace("<testsuites>", "<!DOCTYPE testsuites><testsuites>"))
    with pytest.raises(ParseError, match="DOCTYPE is forbidden"):
        verify(path)


def test_oci_export_validates_digest_even_with_optimization(tmp_path):
    archive = tmp_path / "image.tar"
    with tarfile.open(archive, "w"):
        pass
    metadata = tmp_path / "metadata.json"
    metadata.write_text(json.dumps({"containerimage.digest": "sha256:wrong"}))
    result = subprocess.run(
        [sys.executable, "-IBO", str(SCRIPTS / "verify_oci_export.py"), str(archive), str(metadata)],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 1
    assert "ValueError: invalid OCI blob digest" in result.stderr


@pytest.mark.parametrize(("fault", "error"), [
    (None, None),
    ("duplicate", "duplicate OCI blob member"),
    ("metadata-size", "OCI metadata blob size mismatch"),
    ("layer-size", "OCI layer type or size mismatch"),
    ("large", "exceeds verification bound"),
])
def test_oci_export_binds_blob_identity_and_size(tmp_path, fault, error):
    def descriptor(payload):
        return {"digest": "sha256:" + hashlib.sha256(payload).hexdigest(), "size": len(payload)}

    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"User": "10001:10001"}}).encode()
    if fault == "large":
        config += b" " * (4 * 1024**2)
    layer = b"image layer"
    config_row, layer_row = descriptor(config), descriptor(layer)
    if fault == "metadata-size":
        config_row["size"] += 1
    elif fault == "layer-size":
        layer_row["size"] += 1
    manifest = json.dumps({"config": config_row, "layers": [layer_row]}).encode()
    index = json.dumps({"manifests": [dict(descriptor(manifest), platform={"architecture": "amd64", "os": "linux"})]}).encode()
    archive = tmp_path / "image.tar"
    payloads = [index, manifest, config, layer]
    if fault == "duplicate":
        payloads.append(config)
    with tarfile.open(archive, "w") as tar:
        for payload in payloads:
            member = tarfile.TarInfo("blobs/sha256/" + hashlib.sha256(payload).hexdigest())
            member.size = len(payload)
            tar.addfile(member, io.BytesIO(payload))
    metadata = tmp_path / "metadata.json"
    metadata.write_text(json.dumps({"containerimage.digest": descriptor(index)["digest"]}))
    result = subprocess.run(
        [sys.executable, "-IBO", str(SCRIPTS / "verify_oci_export.py"), str(archive), str(metadata)],
        capture_output=True, text=True, check=False,
    )
    if error is None:
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["layers"] == [layer_row["digest"]]
    else:
        assert result.returncode == 1
        assert error in result.stderr
