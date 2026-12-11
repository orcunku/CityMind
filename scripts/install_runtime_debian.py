#!/usr/bin/env python3
"""Verify and optionally install the pinned Bookworm runtime closure."""

import argparse
import hashlib
import os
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


def installed_inventory():
    rows = subprocess.check_output(
        ["/usr/bin/dpkg-query", "-W", "-f",
         "${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\n"],
        env=ENV, text=True,
    )
    installed = {}
    for status, name, version, arch in (line.split("\t") for line in rows.splitlines()):
        if status == "installed":
            installed[name, arch] = version
    return installed


def verify(policy, directory):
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
    for name, before, after in (row.split("\t") for row in documents["fixed-targets.tsv"].splitlines()):
        arch = "all" if name == "libpam-runtime" else "amd64"
        targets[name, arch] = before, after
    entries = {entry.name: entry for entry in directory.iterdir()}
    require(len(manifest) == len(targets) == 16 and entries.keys() == manifest.keys(),
            "Debian archive inventory differs from the pinned closure")
    paths = []
    observed = set()
    for name in sorted(manifest):
        path = entries[name]
        require(not path.is_symlink() and path.is_file(), f"Debian archive must be a regular file: {name}")
        require(digest(path) == manifest[name], f"Debian archive digest mismatch: {name}")
        # Inspect archive structure only after authenticating the bytes.
        fields = {}
        output = subprocess.check_output(
            ["/usr/bin/dpkg-deb", "-f", str(path), "Package", "Version", "Architecture"],
            env=ENV, text=True,
        )
        for field in output.splitlines():
            key, value = field.split(": ", 1)
            fields[key] = value
        key = fields["Package"], fields["Architecture"]
        require(key in targets and key not in observed and fields["Version"] == targets[key][1],
                f"Unexpected Debian package, version or architecture: {name}")
        observed.add(key)
        paths.append(path)
    require(observed == targets.keys(), "Debian closure is incomplete")
    return targets, paths


def install(targets, paths):
    require(os.geteuid() == 0, "Debian installation requires the isolated image build user")
    expected = installed_inventory()
    for key, (before, after) in targets.items():
        require(expected.get(key) == before, f"Debian base version mismatch: {key[0]}")
        expected[key] = after
    subprocess.run(
        ["/usr/bin/apt-get", "--yes", "--no-download", "--no-remove", "--no-install-recommends",
         "install", *(str(path) for path in paths)],
        env=ENV, check=True,
    )
    require(installed_inventory() == expected, "Installed Debian inventory differs from the closure")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("archives", type=Path)
    parser.add_argument("--install", action="store_true")
    args = parser.parse_args()
    require(args.archives.is_absolute() and args.archives.resolve(strict=True) == args.archives,
            "Debian archive directory must be canonical")
    targets, paths = verify(args.policy, args.archives)
    if args.install:
        install(targets, paths)
    print(f"Verified Debian runtime closure: {len(paths)} exact archives")


if __name__ == "__main__":
    main()
