"""Rehash the selected OCI manifests and layers in a Docker image archive."""
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile

MAX_METADATA = 4 * 1024**2


def require(condition, message):
    if not condition:
        raise ValueError(message)


archive, metadata = map(Path, sys.argv[1:])
with metadata.open("rb") as stream:
    encoded_metadata = stream.read(MAX_METADATA + 1)
require(len(encoded_metadata) <= MAX_METADATA, "build metadata exceeds verification bound")
records = json.loads(encoded_metadata)
build_digest = records["containerimage.digest"]
build_config = records.get("containerimage.config.digest")

with tarfile.open(archive, "r") as image:
    blobs = {}
    for member in image:
        if re.fullmatch(r"blobs/sha256/[0-9a-f]{64}", member.name):
            require(member.name not in blobs, "duplicate OCI blob member")
            blobs[member.name] = member

    def get(digest, expected_size=None):
        alg, encoded = digest.split(":")
        require(alg == "sha256" and re.fullmatch(r"[0-9a-f]{64}", encoded), "invalid OCI blob digest")
        member = blobs[f"blobs/{alg}/{encoded}"]
        require(member.isreg(), "OCI blob is not a regular file")
        require(0 < member.size <= MAX_METADATA and (expected_size is None or member.size == expected_size),
                "OCI metadata blob size mismatch or exceeds verification bound")
        with image.extractfile(member) as stream:
            raw = stream.read(member.size)
        require(len(raw) == member.size and hashlib.sha256(raw).hexdigest() == encoded, "OCI blob hash mismatch")
        return raw

    root = json.loads(get(build_digest))
    if "manifests" in root:
        [platform] = [row for row in root["manifests"]
                      if row.get("platform") == {"architecture": "amd64", "os": "linux"}]
        manifest_digest = platform["digest"]
        require(type(platform.get("size")) is int, "invalid OCI manifest descriptor size")
        manifest = json.loads(get(manifest_digest, platform["size"]))
    else:
        manifest_digest, manifest = build_digest, root
    config_digest = manifest["config"]["digest"]
    require(build_config is None or config_digest == build_config, "build config differs from export")
    require(type(manifest["config"].get("size")) is int, "invalid OCI config descriptor size")
    config = json.loads(get(config_digest, manifest["config"]["size"]))
    require(config["architecture"] == "amd64" and config["os"] == "linux", "unexpected image platform")
    require(config["config"]["User"] == "10001:10001", "unexpected runtime user")
    for layer in manifest["layers"]:
        alg, encoded = layer["digest"].split(":")
        require(alg == "sha256" and re.fullmatch(r"[0-9a-f]{64}", encoded), "invalid OCI layer digest")
        member = blobs[f"blobs/{alg}/{encoded}"]
        require(type(layer.get("size")) is int and member.isreg() and member.size == layer["size"],
                "OCI layer type or size mismatch")
        with image.extractfile(member) as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == encoded, "OCI layer hash mismatch")
    print(json.dumps({"index": build_digest, "manifest": manifest_digest, "config": config_digest,
                      "layers": [item["digest"] for item in manifest["layers"]]}, sort_keys=True))
