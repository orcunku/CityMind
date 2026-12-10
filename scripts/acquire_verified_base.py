"""Acquire and verify the approved immutable Package 04 Bookworm base."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import shutil
import sys
import urllib.parse
import urllib.request

BASE = Path(sys.argv[1])
IMAGE = "1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d"
REGISTRY = "https://registry-1.docker.io/v2/library/python"

def request(url, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": "CityMind-P04-verification", **(headers or {})})
    response = urllib.request.urlopen(req, timeout=30)
    assert urllib.parse.urlsplit(response.geturl()).scheme == "https"
    return response

def save(path, data):
    with path.open("xb") as stream:
        stream.write(data)

def fetch(url, path, digest, size, headers=None):
    assert size <= 100_000_000 and shutil.disk_usage(path.parent).free >= 3 * 1024**3 + size
    actual = hashlib.sha256()
    observed = 0
    with request(url, headers) as response, path.open("xb") as stream:
        while block := response.read(1024**2):
            observed += len(block)
            assert observed <= size, path.name
            actual.update(block)
            stream.write(block)
    assert (actual.hexdigest(), observed) == (digest, size), path.name
    print(f"verified sha256:{digest} {observed} {path.name}", flush=True)

bearer = "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Alibrary%2Fpython%3Apull"
with request(bearer) as response:
    token = json.load(response)["token"]
authorization = {"Authorization": f"Bearer {token}"}
with request(f"{REGISTRY}/manifests/sha256:{IMAGE}", {
    **authorization,
    "Accept": "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
}) as response:
    encoded = response.read(1024**2 + 1)
    assert len(encoded) <= 1024**2 and hashlib.sha256(encoded).hexdigest() == IMAGE
    assert response.headers["Docker-Content-Digest"] == "sha256:" + IMAGE

manifest = json.loads(encoded)
assert manifest["schemaVersion"] == 2 and 0 < len(manifest["layers"]) <= 12
blobs = BASE / "blobs/sha256"
blobs.mkdir(parents=True)
save(blobs / IMAGE, encoded)
descriptors = [manifest["config"], *manifest["layers"]]
assert sum(row["size"] for row in descriptors) <= 120_000_000
for descriptor in descriptors:
    algorithm, digest = descriptor["digest"].split(":")
    assert algorithm == "sha256" and len(bytes.fromhex(digest)) == 32
    fetch(f"{REGISTRY}/blobs/{descriptor['digest']}", blobs / digest, digest, descriptor["size"], authorization)

config = json.loads((blobs / manifest["config"]["digest"][7:]).read_bytes())
assert config["os"] == "linux" and config["architecture"] == "amd64"
assert "PYTHON_VERSION=3.12.16" in config["config"]["Env"]
assert len(config["rootfs"]["diff_ids"]) == len(manifest["layers"])
for descriptor, expected in zip(manifest["layers"], config["rootfs"]["diff_ids"], strict=True):
    assert descriptor["mediaType"].endswith(("+gzip", ".gzip")), descriptor["mediaType"]
    with gzip.open(blobs / descriptor["digest"][7:], "rb") as stream:
        assert "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest() == expected
    print(f"verified uncompressed layer {expected}", flush=True)

platform = {"architecture": "amd64", "os": "linux"}
save(BASE / "oci-layout", b'{"imageLayoutVersion":"1.0.0"}\n')
save(BASE / "index.json", json.dumps({
    "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
    "manifests": [{"digest": "sha256:" + IMAGE, "mediaType": manifest["mediaType"], "size": len(encoded),
                   "platform": platform, "annotations": {"org.opencontainers.image.ref.name": "p04-bookworm"}}],
}, sort_keys=True).encode() + b"\n")
print(f"verified immutable base manifest sha256:{IMAGE}, platform {platform}, Python 3.12.16", flush=True)
