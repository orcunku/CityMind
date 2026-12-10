"""Record target wheel selection and stage exact offline installation profiles."""

import argparse
from email.parser import BytesParser
import json
from pathlib import Path
import re
import shutil
from zipfile import ZipFile

from verify_supply_chain import checksum, name_key, require, verify_lock, verify_profiles, verify_wheels


PROFILES = ("test", "runtime-api", "runtime-dashboard", "tooling")


def wheel_inventory(directory):
    packages = {}
    for path in sorted(directory.iterdir()):
        require(path.suffix == ".whl", f"unexpected non-wheel artifact: {path.name}")
        digest = checksum(path)
        with ZipFile(path) as wheel:
            files = [entry for entry in wheel.infolist()
                     if re.fullmatch(r"[^/]+\.dist-info/METADATA", entry.filename)]
            require(len(files) == 1 and files[0].file_size <= 1024**2,
                    f"invalid wheel metadata: {path.name}")
            metadata = BytesParser().parsebytes(wheel.read(files[0]))
        names, versions = metadata.get_all("Name"), metadata.get_all("Version")
        require(names and versions and len(names) == len(versions) == 1,
                f"invalid wheel identity: {path.name}")
        name = name_key(names[0])
        require(name not in packages, f"multiple wheels selected for {name}")
        packages[name] = {"filename": path.name, "version": versions[0], "sha256": digest}
    return packages


def stage(locks, downloads, output):
    output.mkdir(mode=0o700)
    union_wheels = wheel_inventory(downloads / "test")
    tooling_wheels = wheel_inventory(downloads / "tooling")
    manifests = []
    for profile in PROFILES:
        lock = locks / f"{profile}.lock"
        depot = downloads / ("tooling" if profile == "tooling" else "test")
        wheel_source = tooling_wheels if profile == "tooling" else union_wheels
        names = {name_key(name) for name in re.findall(r"^([a-zA-Z0-9_.-]+)==", lock.read_text(), re.M)}
        packages = {name: wheel_source[name] for name in sorted(names)}
        if profile in {"test", "tooling"}:
            require(packages.keys() == wheel_source.keys(), f"extra acquired wheels for {profile}")
        verify_lock(lock, packages)
        directory = output / profile
        wheels = directory / "wheels"
        wheels.mkdir(mode=0o700, parents=True)
        for record in packages.values():
            filename = record["filename"]
            shutil.copyfile(depot / filename, wheels / filename)
        verify_wheels(wheels, packages)
        shutil.copyfile(lock, directory / "profile.lock")
        manifest = {"schema": 1, "profile": profile, "lock_sha256": checksum(lock), "packages": packages}
        with (directory / "wheel-manifest.json").open("x", encoding="utf-8") as stream:
            json.dump(manifest, stream, sort_keys=True, indent=2)
            stream.write("\n")
        if profile != "tooling":
            manifests.append(manifest)
    verify_profiles(manifests)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("locks", type=Path)
    parser.add_argument("downloads", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage(args.locks, args.downloads, args.output)


if __name__ == "__main__":
    main()
