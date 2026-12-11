"""Verify local build inputs and compare evidence from the exact built image."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import runpy

installer = runpy.run_path(str(Path(__file__).with_name("install_runtime_debian.py")))
POLICY = installer["POLICY"]
digest = installer["digest"]
parse_inventory = installer["parse_inventory"]
require = installer["require"]


def read_json(path):
    return json.loads(path.read_bytes())


def verify_base(layout, pin, python):
    blobs = layout / "blobs/sha256"

    def blob(identifier, size=None):
        require(re.fullmatch(r"sha256:[a-f0-9]{64}", identifier), "Invalid OCI digest")
        path = blobs / identifier[7:]
        require(size is None or path.stat().st_size == size, "OCI blob size mismatch")
        require(digest(path) == identifier[7:], "OCI blob digest mismatch")
        return path

    manifest = read_json(blob(f"sha256:{pin}"))
    descriptor = manifest["config"]
    config = read_json(blob(descriptor["digest"], descriptor["size"]))
    require((config["os"], config["architecture"]) == ("linux", "amd64"),
            "Unexpected base platform")
    require(f"PYTHON_VERSION={python}" in config["config"]["Env"], "Unexpected base Python")
    layers = config["rootfs"]["diff_ids"]
    require(layers and config["rootfs"]["type"] == "layers", "Missing base layers")
    for descriptor, expected in zip(manifest["layers"], layers, strict=True):
        require(descriptor["mediaType"].endswith(("+gzip", ".gzip")), "Unexpected layer format")
        with gzip.open(blob(descriptor["digest"], descriptor["size"]), "rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        require(f"sha256:{actual}" == expected, "Base filesystem layer digest mismatch")
    return {"manifest": f"sha256:{pin}", "diff_ids": layers, "config": manifest["config"]["digest"]}


def verify_image(base, image, metadata, identity):
    require(image["Id"] == identity == metadata["containerimage.config.digest"],
            "BuildKit and loaded image configuration digests differ")
    require(image["RootFS"]["Type"] == "layers", "Missing image filesystem layers")
    require((image["Os"], image["Architecture"], image["Config"]["User"])
            == ("linux", "amd64", "10001:10001"), "Unexpected image platform or user")
    layers = image["RootFS"]["Layers"]
    prefix = base["diff_ids"]
    require(prefix and len(layers) > len(prefix) and layers[:len(prefix)] == prefix,
            "Final image does not descend from the approved base layers")
    return {"image": identity, "base_manifest": base["manifest"], "diff_ids": layers}


def verify_inventory(policy, receipt, actual):
    require(receipt["policy"] == POLICY, "Image closure policy differs from pinned policy")
    for name, pin in POLICY.items():
        require(digest(policy / name) == pin, "Local closure policy digest changed")
    observed = parse_inventory(actual)
    recorded = parse_inventory("\n".join("\t".join(row) for row in receipt["inventory"]))
    require(observed == recorded, "Final image dpkg database differs from closure output")
    archives = {row.split("  ", 1)[1]
                for row in (policy / "deb-closure.sha256").read_text(encoding="ascii").splitlines()}
    for row in (policy / "fixed-targets.tsv").read_text(encoding="ascii").splitlines():
        name, _, version = row.split("\t")
        stem = f"{name}_{version.replace(':', '%3a')}"
        [arch] = [arch for arch in ("amd64", "all") if f"{stem}_{arch}.deb" in archives]
        status, installed = observed.get((name, arch), ("", ""))
        require(status.endswith(" ok installed") and installed == version,
                f"Final image target mismatch: {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    base = modes.add_parser("base")
    base.add_argument("layout", type=Path)
    base.add_argument("pin")
    base.add_argument("python")
    image = modes.add_parser("image")
    for name in ("base", "image", "metadata"):
        image.add_argument(name, type=Path)
    image.add_argument("identity")
    inventory = modes.add_parser("inventory")
    for name in ("policy", "receipt", "inventory"):
        inventory.add_argument(name, type=Path)
    args = parser.parse_args()
    if args.mode == "base":
        print(json.dumps(verify_base(args.layout, args.pin, args.python), sort_keys=True))
    elif args.mode == "image":
        [image] = read_json(args.image)
        print(json.dumps(verify_image(read_json(args.base), image, read_json(args.metadata),
                                      args.identity), sort_keys=True))
    else:
        verify_inventory(args.policy, read_json(args.receipt), args.inventory.read_text(encoding="ascii"))


if __name__ == "__main__":
    main()
