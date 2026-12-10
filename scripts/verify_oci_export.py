"""Rehash the selected OCI manifests and layers in a Docker image archive."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile

archive, metadata = map(Path, sys.argv[1:])
records = json.loads(metadata.read_bytes())
build_digest = records["containerimage.digest"]
build_config = records.get("containerimage.config.digest")

with tarfile.open(archive, "r") as image:
    def get(digest):
        alg, encoded = digest.split(":")
        assert alg == "sha256" and len(bytes.fromhex(encoded)) == 32
        with image.extractfile(f"blobs/{alg}/{encoded}") as stream:
            raw = stream.read()
        assert hashlib.sha256(raw).hexdigest() == encoded
        return raw

    root = json.loads(get(build_digest))
    if "manifests" in root:
        [platform] = [row for row in root["manifests"]
                      if row.get("platform") == {"architecture": "amd64", "os": "linux"}]
        manifest_digest = platform["digest"]
        manifest = json.loads(get(manifest_digest))
    else:
        manifest_digest, manifest = build_digest, root
    config_digest = manifest["config"]["digest"]
    assert build_config is None or config_digest == build_config
    config = json.loads(get(config_digest))
    assert config["architecture"] == "amd64" and config["os"] == "linux"
    assert config["config"]["User"] == "10001:10001"
    for layer in manifest["layers"]:
        alg, encoded = layer["digest"].split(":")
        assert alg == "sha256" and len(bytes.fromhex(encoded)) == 32
        member = image.getmember(f"blobs/{alg}/{encoded}")
        assert member.size == layer["size"]
        with image.extractfile(member) as stream:
            assert hashlib.file_digest(stream, "sha256").hexdigest() == encoded
    print(json.dumps({"index": build_digest, "manifest": manifest_digest, "config": config_digest,
                      "layers": [item["digest"] for item in manifest["layers"]]}, sort_keys=True))
