#!/usr/bin/env bash
# Build the two runtime images from independently approved local artifacts.
set -euo pipefail
umask 077

if (( $# != 7 && $# != 8 )); then
    printf '%s\n' "Usage: $0 OCI_LAYOUT BASE_SHA256 PYTHON_VERSION API_PROFILE API_MANIFEST_SHA256 DASHBOARD_PROFILE DASHBOARD_MANIFEST_SHA256 [VERIFIED_DEBIAN_ARCHIVES]" >&2
    exit 2
fi

repository=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
layout=$(realpath -e -- "$1")
base_pin=$2
approved_base=1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d
python_version=$3
api_profile=$(realpath -e -- "$4")
api_pin=$5
dashboard_profile=$(realpath -e -- "$6")
dashboard_pin=$7
if [[ ! $base_pin =~ ^[0-9a-f]{64}$ || ! $python_version =~ ^3\.12\.[0-9]+$ ||
    ! $api_pin =~ ^[0-9a-f]{64}$ || ! $dashboard_pin =~ ^[0-9a-f]{64}$ ]]; then
    printf '%s\n' "Expected SHA-256 pins and an exact CPython 3.12 patch version" >&2
    exit 2
fi

if [[ $base_pin != "$approved_base" ]]; then
    printf '%s\n' "Unexpected base image digest" >&2
    exit 2
fi
test -f "$layout/oci-layout"
test -f "$layout/index.json"
printf '%s  %s\n' "$base_pin" "$layout/blobs/sha256/$base_pin" | sha256sum --check --strict
for directory in "$layout" "$api_profile" "$dashboard_profile"; do
    if [[ $directory == "$repository" || $directory == "$repository/"* ]]; then
        printf '%s\n' "Stage the base image and wheel profiles outside the build checkout" >&2
        exit 2
    fi
done

for directory in "$api_profile" "$dashboard_profile"; do
    diff -q <(printf '%s\n' profile.lock wheel-manifest.json wheels) \
        <(find "$directory" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)
    [[ -d "$directory/wheels" && ! -L "$directory/wheels" ]]
done

debian_args=()
if (( $# == 8 )); then
    debian_archives=$(realpath -e -- "$8")
    if [[ $debian_archives == "$repository" || $debian_archives == "$repository/"* ]]; then
        printf '%s\n' "Stage the Debian archive closure outside the build checkout" >&2
        exit 2
    fi
    python3 -ISB "$repository/scripts/install_runtime_debian.py" \
        "$repository/requirements/locks/bookworm-runtime-amd64" "$debian_archives"
    debian_args=(--build-context "citymind-debian-archives=$debian_archives"
                 --build-arg CITYMIND_DEBIAN_STAGE=base-with-debian)
fi

output=$(mktemp -d "${CITYMIND_BUILD_EVIDENCE_PARENT:-/tmp}/citymind-verified-images.XXXXXXXX")
chmod 700 "$output"
printf 'Build evidence %s\n' "$output"
if (( ${#debian_args[@]} )); then
    cp "$repository/requirements/locks/bookworm-runtime-amd64/"{deb-closure.sha256,fixed-targets.tsv} "$output/"
fi
for service in api dashboard; do
    if [[ $service == api ]]; then
        directory=$api_profile
        pin=$api_pin
    else
        directory=$dashboard_profile
        pin=$dashboard_pin
    fi
    python3 -ISB "$repository/scripts/verify_supply_chain.py" \
        --expected-profile "runtime-$service" --lock "$directory/profile.lock" \
        --wheel-manifest "$directory/wheel-manifest.json" --wheel-manifest-sha256 "$pin" \
        --wheelhouse "$directory/wheels" --sbom "$output/$service-selected.cdx.json"
done

build_tag="verified-$(openssl rand -hex 8)"
for service in api dashboard; do
    if [[ $service == api ]]; then
        directory=$api_profile
        pin=$api_pin
    else
        directory=$dashboard_profile
        pin=$dashboard_pin
    fi
    image="citymind-$service:$build_tag"
    docker buildx build --network none --platform linux/amd64 --no-cache --load \
        --file "$repository/Dockerfile.$service" --tag "$image" \
        --build-context "citymind-base=oci-layout://$layout@sha256:$base_pin" \
        --build-context "citymind-wheels=$directory" \
        --build-arg CITYMIND_BASE=citymind-base "${debian_args[@]}" \
        --build-arg "CITYMIND_PYTHON_VERSION=$python_version" \
        --build-arg "CITYMIND_WHEEL_MANIFEST_SHA256=$pin" \
        --metadata-file "$output/$service-build.json" "$repository"
    docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}} {{.Config.User}}' "$image" \
        > "$output/$service-image.txt"
    read -r image_id platform identity < "$output/$service-image.txt"
    [[ $image_id =~ ^sha256:[0-9a-f]{64}$ && $platform == linux/amd64 && $identity == 10001:10001 ]]
done

read -r api_image_id _ < "$output/api-image.txt"
read -r dashboard_image_id _ < "$output/dashboard-image.txt"
CITYMIND_API_IMAGE="citymind-api:$build_tag" CITYMIND_DASHBOARD_IMAGE="citymind-dashboard:$build_tag" \
    CITYMIND_API_IMAGE_ID="$api_image_id" CITYMIND_DASHBOARD_IMAGE_ID="$dashboard_image_id" \
    bash "$repository/scripts/smoke_containers.sh"
