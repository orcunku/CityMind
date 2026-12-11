"""Acquire and verify the approved immutable Package 04 Bookworm base."""
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import urllib.parse
import urllib.request


def require(condition, message):
    if not condition:
        raise ValueError(message)


IMAGE = "1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d"
REGISTRY = "https://registry-1.docker.io/v2/library/python"
AUTHORITY = "auth.docker.io"
REGISTRY_HOST = "registry-1.docker.io"
# Docker Hub's documented pull/push CDN.
BLOB_CDN = "production.cloudfront.docker.com"


def https_url(url, hosts):
    require(not any(ord(char) <= 32 or ord(char) == 127 for char in url),
            "unexpected character in base acquisition URL")
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == "https" and parsed.netloc in hosts and not parsed.fragment,
            "unapproved base acquisition origin")
    return parsed


class DockerRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        source = https_url(req.full_url, {REGISTRY_HOST})
        require(re.fullmatch(r"/v2/library/python/blobs/sha256:[0-9a-f]{64}", source.path),
                "redirect outside the approved Docker blob route")
        https_url(newurl, {BLOB_CDN})
        redirect = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirect is not None:
            redirect.remove_header("Authorization")
        return redirect


def request(url, headers=None):
    origin = https_url(url, {AUTHORITY, REGISTRY_HOST})
    req = urllib.request.Request(url, headers={"User-Agent": "CityMind-P04-verification"})
    for name, value in (headers or {}).items():
        if name.lower() == "authorization":
            require(origin.netloc == REGISTRY_HOST, "registry token sent to a different origin")
            req.add_unredirected_header(name, value)
        else:
            req.add_header(name, value)
    return urllib.request.build_opener(DockerRedirect()).open(req, timeout=30)


def save(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def fetch(url, path, digest, size, headers=None):
    require(type(size) is int and 0 <= size <= 100_000_000 and shutil.disk_usage(path.parent).free >= 3 * 1024**3 + size, "invalid blob size or insufficient disk capacity")
    actual = hashlib.sha256()
    observed = 0
    with request(url, headers) as response, path.open("xb") as stream:
        while block := response.read(1024**2):
            observed += len(block)
            require(observed <= size, path.name)
            actual.update(block)
            stream.write(block)
    require((actual.hexdigest(), observed) == (digest, size), path.name)
    print(f"verified sha256:{digest} {observed} {path.name}", flush=True)


def main(base):
    bearer = "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Alibrary%2Fpython%3Apull"
    with request(bearer) as response:
        token = json.load(response)["token"]
    authorization = {"Authorization": f"Bearer {token}"}
    with request(f"{REGISTRY}/manifests/sha256:{IMAGE}", {
        **authorization,
        "Accept": "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
    }) as response:
        encoded = response.read(1024**2 + 1)
        require(len(encoded) <= 1024**2 and hashlib.sha256(encoded).hexdigest() == IMAGE, "base manifest bytes differ from pin")
        require(response.headers["Docker-Content-Digest"] == "sha256:" + IMAGE, "base manifest response digest differs from pin")

    manifest = json.loads(encoded)
    require(manifest["schemaVersion"] == 2 and 0 < len(manifest["layers"]) <= 12, "unsupported base manifest shape")
    blobs = base / "blobs/sha256"
    blobs.mkdir(parents=True)
    save(blobs / IMAGE, encoded)
    descriptors = [manifest["config"], *manifest["layers"]]
    require(sum(row["size"] for row in descriptors) <= 120_000_000, "base exceeds the aggregate download limit")
    for descriptor in descriptors:
        algorithm, digest = descriptor["digest"].split(":")
        require(algorithm == "sha256" and re.fullmatch(r"[0-9a-f]{64}", digest), "invalid OCI descriptor digest")
        fetch(f"{REGISTRY}/blobs/{descriptor['digest']}", blobs / digest, digest, descriptor["size"], authorization)

    config = json.loads((blobs / manifest["config"]["digest"][7:]).read_bytes())
    require(config["os"] == "linux" and config["architecture"] == "amd64", "unexpected base platform")
    require("PYTHON_VERSION=3.12.16" in config["config"]["Env"], "unexpected base Python version")
    require(len(config["rootfs"]["diff_ids"]) == len(manifest["layers"]), "base layer inventory differs")
    for descriptor, expected in zip(manifest["layers"], config["rootfs"]["diff_ids"], strict=True):
        require(descriptor["mediaType"].endswith(("+gzip", ".gzip")), descriptor["mediaType"])
        with gzip.open(blobs / descriptor["digest"][7:], "rb") as stream:
            require("sha256:" + hashlib.file_digest(stream, "sha256").hexdigest() == expected, "uncompressed layer digest mismatch")
        print(f"verified uncompressed layer {expected}", flush=True)

    platform = {"architecture": "amd64", "os": "linux"}
    save(base / "oci-layout", b'{"imageLayoutVersion":"1.0.0"}\n')
    save(base / "index.json", json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{"digest": "sha256:" + IMAGE, "mediaType": manifest["mediaType"], "size": len(encoded),
                       "platform": platform, "annotations": {"org.opencontainers.image.ref.name": "p04-bookworm"}}],
    }, sort_keys=True).encode() + b"\n")
    print(f"verified immutable base manifest sha256:{IMAGE}, platform {platform}, Python 3.12.16", flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
