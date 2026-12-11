#!/usr/bin/env python3
"""Verify approved wheel selection and produce a lock-bound CycloneDX SBOM."""

import argparse
import base64
import csv
from email.parser import BytesParser
import hashlib
from importlib.metadata import distributions
import io
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import quote
from zipfile import ZipFile


DIGEST = re.compile(r"[0-9a-f]{64}")
PACKAGE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
VERSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.!+_-]*")
WHEEL = re.compile(r"[A-Za-z0-9_.+!-]+\.whl")
REQUIREMENT = re.compile(r"([A-Za-z0-9_.-]+)==([^ ]+)((?: +--hash=sha256:[0-9a-f]{64})+)")
FORBIDDEN = {"google-genai", "google-generativeai", "google-ai-generativelanguage", "google-auth"}
PROFILE_NAMES = {"runtime-api", "runtime-dashboard", "test", "tooling", "eval-deepeval", "eval-ragas"}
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
    require(manifest["schema"] == 1 and manifest["profile"] in PROFILE_NAMES,
            "unsupported manifest profile or schema")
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
    if manifest["profile"] == "runtime-api":
        require("streamlit" not in packages, "dashboard tooling in the API runtime closure")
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


def verify_archive_record(wheel, metadata_path):
    record_path = metadata_path.rsplit("/", 1)[0] + "/RECORD"
    signatures = {record_path + ".jws", record_path + ".p7s"}
    members = {}
    seen = set()
    for member in wheel.infolist():
        name = member.filename.removesuffix("/")
        require(name and name not in seen and not {"", ".", ".."}.intersection(name.split("/"))
                and "\\" not in name and member.orig_filename == member.filename
                and not stat.S_ISLNK(member.external_attr >> 16),
                f"unsafe, duplicate or symlinked wheel member: {name}")
        seen.add(name)
        if not member.is_dir():
            members[name] = member
    require(record_path in members and members[record_path].file_size <= 16 * 1024**2,
            "wheel RECORD is missing or exceeds verification bound")
    expected = members.keys() - signatures
    verified = set()
    with wheel.open(members[record_path]) as stream:
        for row in csv.reader(io.TextIOWrapper(stream, encoding="utf-8", newline="")):
            require(len(row) == 3, "invalid wheel RECORD row")
            name, digest, size = row
            require(name in expected and name not in verified, f"unexpected or duplicate wheel RECORD member: {name}")
            verified.add(name)
            if name == record_path:
                require(not (digest or size), "wheel RECORD must not hash itself")
                continue
            member = members[name]
            algorithm, separator, pin = digest.partition("=")
            require(separator and algorithm in {"sha256", "sha384", "sha512"}
                    and size.isascii() and size.isdecimal() and int(size) == member.file_size,
                    f"invalid wheel RECORD hash or size: {name}")
            with wheel.open(member) as payload:
                observed = base64.urlsafe_b64encode(hashlib.file_digest(payload, algorithm).digest())
            require(observed.decode().rstrip("=") == pin, f"wheel RECORD digest differs: {name}")
    require(verified == expected, "wheel RECORD does not cover every archive member")


def verify_wheels(directory, packages):
    selected = {row["filename"] for row in packages.values()}
    require(len(selected) == len(packages) and {path.name for path in directory.iterdir()} == selected,
            "wheelhouse differs from the approved artifact inventory")
    for name, record in packages.items():
        path = directory / record["filename"]
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as source:
            require(stat.S_ISREG(os.fstat(source.fileno()).st_mode), f"expected regular wheel: {path.name}")
            require(hashlib.file_digest(source, "sha256").hexdigest() == record["sha256"],
                    f"wheel SHA-256 mismatch: {path.name}")
            source.seek(0)
            with ZipFile(source) as wheel:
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
                verify_archive_record(wheel, descriptors[0].filename)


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


def install_records(install_root, site):
    """Check all hash-bearing RECORD entries within a single offline install."""
    install_root = install_root.resolve(strict=True)
    site = site.resolve(strict=True)
    require(site.is_relative_to(install_root), "site-packages is outside its installation root")
    records = {}
    seen = set()
    for metadata in sorted(site.glob("*.dist-info")):
        require(metadata.is_dir() and not metadata.is_symlink(), "invalid distribution metadata directory")
        record = metadata / "RECORD"
        require(record.is_file() and not record.is_symlink(), f"missing RECORD: {metadata.name}")
        rows = []
        own_record = False
        with record.open(encoding="utf-8", newline="") as stream:
            for row in csv.reader(stream):
                require(len(row) == 3, f"invalid RECORD row: {metadata.name}")
                name, digest, size = row
                require(name and not Path(name).is_absolute() and "\\" not in name,
                        f"invalid RECORD member: {metadata.name}")
                entry = site / name
                target = entry.resolve(strict=True)
                require(target.is_relative_to(install_root) and target not in seen and not entry.is_symlink(),
                        f"escaped, repeated or symlinked RECORD member: {name}")
                seen.add(target)
                if target == record:
                    require(not (digest or size), "RECORD must not hash itself")
                    own_record = True
                else:
                    require(entry.is_file() and size.isascii() and size.isdecimal()
                            and int(size) == entry.stat().st_size and digest.startswith("sha256="),
                            f"unexpected unhashed or incorrectly sized RECORD member: {name}")
                    observed = base64.urlsafe_b64encode(bytes.fromhex(checksum(entry))).decode().rstrip("=")
                    require(observed == digest.removeprefix("sha256="), f"installed file digest differs: {name}")
                rows.append(row)
        require(own_record, f"RECORD self entry missing: {metadata.name}")
        records[metadata.name] = sorted(rows)
    require(records, "installation has no RECORD files")
    for entry in site.rglob("*"):
        require(not entry.is_symlink() and (entry.is_dir() or entry in seen),
                f"unrecorded installed path: {entry.relative_to(site)}")
    return records


def verify_reproducibility(installations, packages):
    one, two = installations
    require(Path(one[0]).resolve(strict=True) != Path(two[0]).resolve(strict=True),
            "reproducibility requires two distinct installations")
    records = []
    for root, site in installations:
        root, site = Path(root), Path(site)
        verify_install([site], packages)
        snapshot = install_records(root, site)
        require(len(snapshot) == len(packages), "RECORD count differs from the wheel profile")
        records.append(snapshot)
    require(records[0] == records[1], "repeated installations have different RECORD sets")
    return hashlib.sha256(json.dumps(records[0], sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def verify_profiles(manifests):
    by_name = {}
    for manifest in manifests:
        name = manifest["profile"]
        require(name not in by_name, f"duplicate alignment profile: {name}")
        by_name[name] = manifest["packages"]
    require(by_name.keys() == {"runtime-api", "runtime-dashboard", "test"},
            "expected API, dashboard and test profiles")
    for profile in ("runtime-api", "runtime-dashboard"):
        for package, record in by_name[profile].items():
            require(by_name["test"].get(package) == record,
                    f"{profile} wheel differs from the test union: {package}")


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
    parser.add_argument("--expected-profile", help="reject artifacts intended for a different profile")
    parser.add_argument("--repeated-install", action="append", nargs=2, metavar=("ROOT", "SITE"),
                        help="independent install root and site-packages (provide exactly twice)")
    parser.add_argument("--aligned-profile", action="append", nargs=3, metavar=("LOCK", "MANIFEST", "PIN"),
                        help="additional reviewed lock and manifest pin for three-profile alignment")
    parser.add_argument("--sbom", required=True, type=Path)
    args = parser.parse_args()
    try:
        require(not args.image_digest or args.installed, "image SBOM requires the installed profile inventory")
        manifest = pins(args.wheel_manifest, args.wheel_manifest_sha256, args.lock)
        if args.expected_profile:
            require(manifest["profile"] == args.expected_profile, "wheel manifest profile mismatch")
        verify_lock(args.lock, manifest["packages"])
        verify_wheels(args.wheelhouse, manifest["packages"])
        if args.installed:
            verify_install(args.installed, manifest["packages"])
        if args.aligned_profile:
            siblings = []
            for lock, wheel_manifest, pin in args.aligned_profile:
                sibling = pins(Path(wheel_manifest), pin, Path(lock))
                verify_lock(Path(lock), sibling["packages"])
                siblings.append(sibling)
            verify_profiles([manifest, *siblings])
        document = sbom(manifest, args.wheel_manifest_sha256, args.image_digest)
        if args.repeated_install:
            require(len(args.repeated_install) == 2, "provide two independent repeated installations")
            record_hash = verify_reproducibility(args.repeated_install, manifest["packages"])
            document["metadata"]["properties"].append({
                "name": "citymind:installed-records:sha256", "value": record_hash,
            })
        with args.sbom.open("x", encoding="utf-8") as stream:
            json.dump(document, stream, sort_keys=True, indent=2)
            stream.write("\n")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"supply-chain verification failed: {error}\n")


if __name__ == "__main__":
    main()
