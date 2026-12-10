#!/usr/bin/env python3
"""Verify approved wheel selection and produce a lock-bound CycloneDX SBOM."""

import argparse
from email.parser import BytesParser
import hashlib
from importlib.metadata import distributions
import json
from pathlib import Path
import re
from urllib.parse import quote
from zipfile import ZipFile


DIGEST = re.compile(r"[0-9a-f]{64}")
PACKAGE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
VERSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.!+_-]*")
WHEEL = re.compile(r"[A-Za-z0-9_.+!-]+\.whl")
REQUIREMENT = re.compile(r"([A-Za-z0-9_.-]+)==([^ ]+)((?: +--hash=sha256:[0-9a-f]{64})+)")
FORBIDDEN = {"google-genai", "google-generativeai", "google-ai-generativelanguage", "google-auth"}
RUNTIME_TEST_TOOLS = {"pytest", "pluggy", "pip-tools", "bandit", "pip-audit", "syft"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def name_key(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def checksum(path):
    require(path.is_file() and not path.is_symlink(), f"expected a regular artifact: {path.name}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique(rows):
    result = {}
    for key, value in rows:
        require(key not in result, f"duplicate manifest key: {key}")
        result[key] = value
    return result


def pins(path, sha, lock):
    require(DIGEST.fullmatch(sha) and checksum(path) == sha, "wheel manifest SHA-256 mismatch")
    manifest = json.loads(path.read_bytes(), object_pairs_hook=unique)
    require(manifest["schema"] == 1 and manifest["profile"] in {
        "runtime-api", "runtime-dashboard", "test", "tooling", "eval-deepeval", "eval-ragas",
    }, "unsupported manifest profile or schema")
    require(checksum(lock) == manifest["lock_sha256"], "lock SHA-256 mismatch")
    packages = manifest["packages"]
    require(isinstance(packages, dict) and packages, "empty package inventory")
    for name, row in packages.items():
        require(PACKAGE.fullmatch(name) and VERSION.fullmatch(row["version"])
                and DIGEST.fullmatch(row["sha256"]) and WHEEL.fullmatch(row["filename"]),
                f"invalid wheel record for {name}")
    require(not FORBIDDEN.intersection(packages), "forbidden Gemini distributions in locked profile")
    if manifest["profile"].startswith("runtime-"):
        require(not RUNTIME_TEST_TOOLS.intersection(packages), "test or tooling distribution in runtime closure")
    return manifest


def verify_lock(lock, packages):
    """Read an already resolved, target-specific pip hash lock."""
    pinned = {}
    pending = ""
    for line in lock.read_text(encoding="utf-8").splitlines():
        content = line.split("#", 1)[0].strip()
        if not content:
            continue
        pending = f"{pending} {content}".strip()
        if pending.endswith(chr(92)):
            pending = pending[:-1].rstrip()
            continue
        matched = REQUIREMENT.fullmatch(pending)
        require(matched is not None, "lock contains an unsupported or unhashed requirement")
        name, version, hashes = matched.groups()
        key = name_key(name)
        require(key not in pinned, f"duplicate lock requirement: {key}")
        pinned[key] = (version, {entry.rsplit(":", 1)[1] for entry in hashes.split()})
        pending = ""
    require(not pending and pinned.keys() == packages.keys(), "lock package inventory differs")
    for key, (version, hashes) in pinned.items():
        row = packages[key]
        require(version == row["version"] and row["sha256"] in hashes,
                f"approved wheel version or SHA-256 missing from lock: {key}")


def verify_wheels(directory, packages):
    selected = {row["filename"] for row in packages.values()}
    require(len(selected) == len(packages) and {path.name for path in directory.iterdir()} == selected,
            "wheelhouse differs from the approved artifact inventory")
    for name, record in packages.items():
        path = directory / record["filename"]
        require(checksum(path) == record["sha256"], f"wheel SHA-256 mismatch: {path.name}")
        with ZipFile(path) as wheel:
            descriptors = [entry for entry in wheel.infolist()
                           if re.fullmatch(r"[^/]+\.dist-info/METADATA", entry.filename)]
            require(len(descriptors) == 1 and descriptors[0].file_size <= 1024**2,
                    f"invalid wheel metadata: {path.name}")
            with wheel.open(descriptors[0]) as stream:
                metadata = BytesParser().parsebytes(stream.read(1024**2 + 1))
            require(metadata.get_all("Name") and len(metadata.get_all("Name")) == 1
                    and name_key(metadata["Name"]) == name
                    and metadata.get_all("Version") == [record["version"]],
                    f"wheel metadata differs from approved package: {name}")


def verify_install(paths, packages):
    observed = {}
    for dist in distributions(path=[str(path) for path in paths]):
        name = dist.metadata["Name"]
        require(name is not None, "installed metadata has no distribution name")
        key = name_key(name)
        require(key not in observed, f"duplicate installed distribution: {key}")
        observed[key] = dist.version
    expected = {name: row["version"] for name, row in packages.items()}
    require(observed == expected, "installed inventory drift: "
            f"missing={sorted(expected.keys() - observed.keys())}, "
            f"unexpected={sorted(observed.keys() - expected.keys())}, "
            f"version_drift={sorted(name for name in observed.keys() & expected.keys() if observed[name] != expected[name])}")


def sbom(manifest, pin, image=None):
    properties = [
        {"name": "citymind:lock:sha256", "value": manifest["lock_sha256"]},
        {"name": "citymind:wheel-manifest:sha256", "value": pin},
    ]
    if image:
        require(image.startswith("sha256:") and DIGEST.fullmatch(image[7:]), "invalid OCI image digest")
        properties.append({"name": "citymind:oci-image:digest", "value": image})
    components = []
    for name, row in sorted(manifest["packages"].items()):
        purl = f"pkg:pypi/{name}@{quote(row['version'], safe='')}"
        components.append({
            "type": "library", "name": name, "version": row["version"], "bom-ref": purl, "purl": purl,
            "hashes": [{"alg": "SHA-256", "content": row["sha256"]}],
            "properties": [{"name": "citymind:wheel:filename", "value": row["filename"]}],
        })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "container" if image else "application",
                                   "name": "citymind-" + manifest["profile"]}, "properties": properties},
        "components": components,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", required=True, type=Path)
    parser.add_argument("--wheel-manifest", required=True, type=Path)
    parser.add_argument("--wheel-manifest-sha256", required=True)
    parser.add_argument("--wheelhouse", required=True, type=Path)
    parser.add_argument("--installed", action="append", type=Path, default=[])
    parser.add_argument("--image-digest")
    parser.add_argument("--sbom", required=True, type=Path)
    args = parser.parse_args()
    try:
        require(not args.image_digest or args.installed, "image SBOM requires the installed profile inventory")
        manifest = pins(args.wheel_manifest, args.wheel_manifest_sha256, args.lock)
        verify_lock(args.lock, manifest["packages"])
        verify_wheels(args.wheelhouse, manifest["packages"])
        if args.installed:
            verify_install(args.installed, manifest["packages"])
        document = sbom(manifest, args.wheel_manifest_sha256, args.image_digest)
        with args.sbom.open("x", encoding="utf-8") as stream:
            json.dump(document, stream, sort_keys=True, indent=2)
            stream.write("\n")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"supply-chain verification failed: {error}\n")


if __name__ == "__main__":
    main()
