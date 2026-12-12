"""Match the 51 historical fixed-version rows against actual acceptance evidence."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy

BUILD = runpy.run_path(str(Path(__file__).with_name("verify_runtime_build.py")))
require = BUILD["require"]
POLICY = Path(__file__).resolve().parents[1] / "requirements/locks/bookworm-runtime-amd64"
HISTORY = "3f488478ebdcfc38de19aeff7105c50e448299597b6e5691ef07dc022f645007"


def historical_rows(raw):
    require(hashlib.sha256(raw).hexdigest() == HISTORY, "historical evidence drift")
    rows = [row for row in json.loads(raw) if row[3]]
    require(len(rows) == len({tuple(row[:2]) for row in rows}) == 51, "historical identity mismatch")
    return rows


def reconcile(rows, inventory, scan, config, diff_ids):
    metadata = scan["Metadata"]
    require(scan["SchemaVersion"] == 2 and scan["ArtifactType"] == "container_image"
            and metadata["ImageID"] == config and metadata["DiffIDs"] == diff_ids
            and metadata["OS"]["Family"] == "debian", "scan identity mismatch")
    [result] = [r for r in scan["Results"] if r.get("Class") == "os-pkgs" and r.get("Type") == "debian"]
    require(not result.get("MisconfSummary") and isinstance(result.get("Vulnerabilities", []), list),
            "invalid OS findings")
    findings = {(v["VulnerabilityID"], v["PkgName"]) for v in result.get("Vulnerabilities", [])}
    targets = {name: (before, after) for name, before, after in
               (line.split("\t") for line in (POLICY / "fixed-targets.tsv").read_text().splitlines())}
    output = []
    for cve, name, old, fixed, severity in rows:
        previous, target = targets[name]
        # Trivy omitted the epoch on the historical bsdutils fix only.
        expected = "1:" + fixed if name == "bsdutils" and fixed == "2.38.1-5+deb12u4" else fixed
        require((previous, target) == (old, expected), "historical version mismatch")
        [(status, installed)] = [v for (package, _), v in inventory.items() if package == name]
        require(status.endswith(" ok installed") and installed == target, "unverified installed version")
        output.append(dict(advisory=cve, package=name, previous=old, fixed=fixed, target=target, installed=installed,
                           severity=severity, reported=(cve, name) in findings))
    return output


def service_report(directory, service, rows):
    def read(suffix):
        return (directory / f"{service}-{suffix}").read_text()

    image, platform, account = read("image.txt").split()
    archive = json.loads(read("oci-verified.json"))
    ancestry = json.loads(read("ancestry.json"))
    require(archive["index"] == ancestry["image"] == image and platform == "linux/amd64"
            and account == "10001:10001", "build and archive disagree")
    inventory = read("dpkg.tsv")
    BUILD["verify_inventory"](POLICY, json.loads(read("closure.json")), inventory)
    status = int(read("scan-exit"))
    require(status in (0, 1), "scanner execution failure")
    results = reconcile(rows, BUILD["parse_inventory"](inventory), json.loads(read("image-vulnerabilities.json")),
                        archive["config"], ancestry["diff_ids"])
    return dict(image=image, scan_exit=status, rows=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("history", type=Path)
    parser.add_argument("build", type=Path)
    args = parser.parse_args()
    require((args.build / "build-and-smoke-passed.txt").read_text().strip() == "acceptance",
            "acceptance evidence required")
    history = historical_rows(args.history.read_bytes())
    reports = {s: service_report(args.build, s, history) for s in ("api", "dashboard")}
    print(json.dumps(reports, sort_keys=True, indent=2))
    raise SystemExit(int(any(r["scan_exit"] or any(x["reported"] for x in r["rows"]) for r in reports.values())))
