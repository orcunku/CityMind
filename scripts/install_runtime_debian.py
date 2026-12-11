#!/usr/bin/env python3
"""Verify and optionally install the pinned Bookworm runtime closure."""

import argparse
import hashlib
import json
import os
import stat
import sys
import tempfile
from pathlib import Path
import subprocess


POLICY = {
    "deb-closure.sha256": "b3b113dca50dd908bdab7ab27042c98cb8493847147dcd5ade8022ca238f048c",
    "fixed-targets.tsv": "f30a8f6f030cdbb904757d0c27752c76e1e4305b37532e804d32b4d6847dc269",
}
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


INVENTORY_FORMAT = "${Status}\t${Package}\t${Version}\t${Architecture}\n"
RECEIPT = Path("/usr/share/citymind/debian-closure.json")


def parse_inventory(rows):
    inventory = {}
    for status, name, version, arch in (line.split("\t") for line in rows.splitlines()):
        key = name, arch
        require(status and name and version and arch and key not in inventory,
                "Invalid or duplicate Debian inventory row")
        inventory[key] = status, version
    require(inventory, "Empty Debian inventory")
    return inventory


def installed_inventory():
    rows = subprocess.check_output(
        ["/usr/bin/dpkg-query", "-W", "-f", INVENTORY_FORMAT], env=ENV, text=True,
    )
    return parse_inventory(rows)


def private_entry(info, kind):
    require(kind(info.st_mode) and info.st_uid == os.geteuid()
            and not info.st_mode & 0o022 and (kind == stat.S_ISDIR or info.st_nlink == 1),
            "Debian archive entry must be an owned, private directory or a single-link regular file")


def stage_archive(directory_fd, name, target):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    except OSError as error:
        raise ValueError(f"Cannot open Debian archive as a regular file: {name}") from error
    with os.fdopen(fd, "rb") as source:
        private_entry(os.fstat(source.fileno()), stat.S_ISREG)
        with target.open("xb") as destination:
            os.fchmod(destination.fileno(), 0o644)
            remaining = 32 * 1024**2
            while block := source.read(1024**2):
                remaining -= len(block)
                require(remaining >= 0, f"Debian archive exceeds verification bound: {name}")
                destination.write(block)


def load_policy(policy):
    documents = {}
    for name, pin in POLICY.items():
        data = (policy / name).read_bytes()
        require(hashlib.sha256(data).hexdigest() == pin, f"Debian policy digest changed: {name}")
        documents[name] = data.decode("ascii")
    manifest = {}
    for row in documents["deb-closure.sha256"].splitlines():
        pin, name = row.split("  ", 1)
        require(Path(name).name == name and name.endswith(".deb") and name not in manifest,
                "Invalid Debian archive name")
        manifest[name] = pin
    targets = {}
    expected_files = {}
    for name, before, after in (row.split("\t") for row in documents["fixed-targets.tsv"].splitlines()):
        stem = f"{name}_{after.replace(':', '%3a')}"
        matches = [(f"{stem}_{arch}.deb", arch) for arch in ("amd64", "all")
                   if f"{stem}_{arch}.deb" in manifest]
        require(len(matches) == 1, f"Missing or ambiguous Debian archive architecture: {name}")
        filename, arch = matches[0]
        require(filename not in expected_files, f"Duplicate Debian package target: {name}")
        expected_files[filename] = (name, arch)
        targets[name, arch] = before, after
    require(len(manifest) == len(targets) == 16 and expected_files.keys() == manifest.keys(),
            "Debian policy inventory differs from the pinned closure")
    return manifest, targets, expected_files


def verify(policy, directory, staged):
    manifest, targets, expected_files = load_policy(policy)
    require(directory.is_absolute() and directory.resolve(strict=True) == directory,
            "Debian archive directory must be canonical")
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        private_entry(os.fstat(directory_fd), stat.S_ISDIR)
        require(set(os.listdir(directory_fd)) == manifest.keys(),
                "Debian archive inventory differs from the pinned closure")
        paths = []
        for name in sorted(manifest):
            path = staged / name
            stage_archive(directory_fd, name, path)
            require(digest(path) == manifest[name], f"Debian archive digest mismatch: {name}")
            key = expected_files[name]
            output = subprocess.check_output(
                ["/usr/bin/dpkg-deb", "-f", str(path), "Package", "Version", "Architecture"],
                env=ENV, text=True,
            )
            expected = {"Package": key[0], "Architecture": key[1], "Version": targets[key][1]}
            fields = {}
            for field in output.splitlines():
                label, sep, value = field.partition(": ")
                require(sep and label in expected and label not in fields,
                        f"Malformed Debian control fields: {name}")
                fields[label] = value
            require(fields == expected, f"Unexpected Debian package, version or architecture: {name}")
            paths.append(path)
    finally:
        os.close(directory_fd)
    return targets, paths


def install(targets, paths, scratch):
    require(os.geteuid() == 0, "Debian installation requires the isolated image build user")
    expected = installed_inventory()
    for key, (before, after) in targets.items():
        current = expected.get(key)
        require(current and current[0].endswith(" ok installed") and current[1] == before,
                f"Debian base version mismatch: {key[0]}")
        expected[key] = current[0], after
    config = scratch / "apt.conf"
    config.write_text(
        'Dir::Etc::parts "/dev/null";\nDir::Etc::main "/dev/null";\n'
        'Dir::Etc::sourcelist "/dev/null";\nDir::Etc::sourceparts "/dev/null";\n'
        f'Dir::State::lists "{scratch}/lists";\nDir::Cache "{scratch}/cache";\n',
        encoding="ascii",
    )
    (scratch / "lists" / "partial").mkdir(parents=True)
    (scratch / "cache" / "archives" / "partial").mkdir(parents=True)
    subprocess.run(
        ["/usr/bin/apt-get", "--yes", "--no-download", "--no-remove", "--no-install-recommends",
         "install", *(str(path) for path in paths)],
        env={**ENV, "APT_CONFIG": str(config)}, check=True,
    )
    audit = subprocess.check_output(["/usr/bin/dpkg", "--audit"], env=ENV, text=True)
    require(not audit.strip(), "Debian package database audit failed")
    require(installed_inventory() == expected, "Installed Debian inventory differs from the closure")
    return sorted([status, name, version, arch] for (name, arch), (status, version) in expected.items())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("archives", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--install", action="store_true")
    mode.add_argument("--stage-to", type=Path)
    args = parser.parse_args()
    require(sys.version_info >= (3, 11), "Debian verifier requires Python 3.11 or later")
    require(not args.install or os.geteuid() == 0,
            "Debian installation requires the isolated image build user")
    with tempfile.TemporaryDirectory(prefix="citymind-debian-", dir="/tmp") as name:
        scratch = Path(name)
        if args.install:
            # Allow the isolated APT sandbox user to read the verified local archives.
            scratch.chmod(0o755)
        targets, paths = verify(args.policy, args.archives, args.stage_to or scratch)
        if args.install:
            rows = install(targets, paths, scratch)
            RECEIPT.parent.mkdir(parents=True, exist_ok=True)
            with RECEIPT.open("x", encoding="ascii") as output:
                json.dump({"policy": POLICY, "inventory": rows}, output, sort_keys=True)
    print(f"Verified Debian runtime closure: {len(paths)} exact archives")


if __name__ == "__main__":
    main()
