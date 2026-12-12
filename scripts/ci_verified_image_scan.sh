#!/usr/bin/env bash
# Scan exact saved runtime images with a checksum-verified Trivy and fresh advisory data.
set -euo pipefail
umask 077
repository=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if ! { (( $# == 2 )) && [[ $1 == --baseline ]]; } &&
   ! { (( $# == 7 )) && [[ $1 == --acceptance ]]; }; then
    printf '%s\n' "Usage: $0 --baseline BUILD_EVIDENCE" \
        "       $0 --acceptance BUILD_EVIDENCE TRIVY TRIVY_SHA256 DB_DIRECTORY DB_SHA256 METADATA_SHA256" >&2
    exit 2
fi
mode=${1#--}
build=$2
test "$(cat "$build/build-mode.txt")" = "$mode"
test "$(cat "$build/build-and-smoke-passed.txt")" = "$mode"
if [[ $mode == acceptance ]]; then
    for service in api dashboard; do
        test -s "$build/$service-ancestry.json"
        python3 -ISB "$repository/scripts/verify_runtime_build.py" inventory "$build" \
            "$build/$service-closure.json" "$build/$service-dpkg.tsv"
    done
fi
scratch=$(mktemp -d)
mkdir "$scratch/tools" "$scratch/cache" "$scratch/images"
db_mount=()
if [[ $mode == acceptance ]]; then
    trivy=$3
    db=$5
    verify_pin() {
        local path=$1 pin=$2
        [[ $path == /* && $path == "$(realpath -e -- "$path")" && -f $path && $pin =~ ^[0-9a-f]{64}$ ]]
        [[ $(sha256sum -- "$path" | cut -d ' ' -f1) == "$pin" ]]
    }
    verify_pin "$trivy" "$4"
    verify_pin "$db/trivy.db" "$6"
    verify_pin "$db/metadata.json" "$7"
    python3 -ISB "$repository/scripts/verify_trivy_freshness.py" "$db/metadata.json"
    db_mount=(--mount "type=bind,src=$db,dst=/cache/db,readonly")
else
    bash "$repository/scripts/acquire_trivy.sh" "$scratch"
    trivy="$scratch/tools/trivy"
    "$trivy" --cache-dir "$scratch/cache" image --download-db-only --no-progress \
        --db-repository ghcr.io/aquasecurity/trivy-db:2
    db="$scratch/cache/db"
fi
sha256sum "$db/trivy.db" "$db/metadata.json" > "$build/trivy-database.sha256"
cp "$db/metadata.json" "$build/trivy-db-metadata.json"
python_base=python@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d
scan=(docker run --rm --pull never --platform linux/amd64 --network none --read-only --cap-drop ALL
    --security-opt no-new-privileges --pids-limit 96 --memory 2g
    --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,noexec,nosuid,size=768m
    --env HOME=/tmp --mount "type=bind,src=$trivy,dst=/trivy,readonly"
    --mount "type=bind,src=$scratch/cache,dst=/cache"
    "${db_mount[@]}"
    --mount "type=bind,src=$scratch/images,dst=/images,readonly"
    --mount "type=bind,src=$build,dst=/evidence"
    "$python_base" /trivy --cache-dir /cache image --offline-scan --skip-db-update --skip-java-db-update --no-progress)
exit_status=0
for service in api dashboard; do
    if [[ $mode == acceptance ]]; then
        python3 -ISB "$repository/scripts/verify_trivy_freshness.py" "$db/metadata.json"
    fi
    read -r identity platform account < "$build/$service-image.txt"
    [[ $platform == linux/amd64 && $account == 10001:10001 ]]
    reference=$(jq -er '."image.name" // ."containerimage.name"' "$build/$service-build.json")
    test "$(docker image inspect --format '{{.Id}}' "$reference")" = "$identity"
    path="$scratch/images/$service.tar"
    docker image save -o "$path" "$reference"
    sha256sum "$path" > "$build/$service-image-archive.sha256"
    python3 -ISB "$repository/scripts/verify_oci_export.py" "$path" "$build/$service-build.json" \
        > "$build/$service-oci-verified.json"
    "${scan[@]}" --input "/images/$service.tar" --format cyclonedx --output "/evidence/$service-image.cdx.json"
    "${scan[@]}" --input "/images/$service.tar" --scanners vuln --format json --exit-code 1 \
        --output "/evidence/$service-image-vulnerabilities.json" && status=0 || status=$?
    printf '%s\n' "$status" > "$build/$service-scan-exit"
    test -s "$build/$service-image-vulnerabilities.json"
    if ((status != 0)); then
        exit_status=1
    fi
done
exit "$exit_status"
