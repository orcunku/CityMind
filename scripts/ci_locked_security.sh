#!/usr/bin/env bash
# Run security checks with only the locked tooling and runtime wheels.
set -euo pipefail
umask 077
repository=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
profiles=$1
output=$2
check=$3
image=python@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d
case "$check" in
    bandit|bandit-expanded) profiles_to_install=(tooling) ;;
    dependencies) profiles_to_install=(tooling runtime-api runtime-dashboard test) ;;
    *)
        printf '%s\n' "Expected bandit, bandit-expanded or dependencies" >&2
        exit 2
        ;;
esac
mkdir -p "$output"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
container=(docker run --rm --pull never --platform linux/amd64 --read-only --cap-drop ALL
    --security-opt no-new-privileges --pids-limit 96 --memory 2g
    --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,noexec,nosuid,size=256m
    --env HOME=/tmp --env PIP_CONFIG_FILE=/dev/null --env PYTHONDONTWRITEBYTECODE=1
    --mount "type=bind,src=$profiles,dst=/profiles,readonly"
    --mount "type=bind,src=$output,dst=/evidence")
"${container[@]}" --network none --mount "type=bind,src=$scratch,dst=/stage" "$image" /bin/bash -euc '
    for profile in "$@"; do
        directory="/stage/$profile"
        python -m venv --without-pip "$directory"
        python -Im pip --isolated --python "$directory" install --no-index --disable-pip-version-check \
            --require-hashes --no-deps --only-binary=:all: --no-compile \
            --find-links "/profiles/$profile/wheels" -r "/profiles/$profile/profile.lock"
        python -Im pip --isolated --python "$directory" check
    done
' citymind-security "${profiles_to_install[@]}"
container+=(--mount "type=bind,src=$scratch,dst=/stage,readonly")

case "$check" in
    bandit)
        "${container[@]}" --network none --mount "type=bind,src=$repository/src,dst=/src,readonly" \
            "$image" /stage/tooling/bin/python -Bm bandit -r /src -f json -o /evidence/bandit.json
        ;;
    bandit-expanded)
        "${container[@]}" --network none \
            --mount "type=bind,src=$repository/src,dst=/src,readonly" \
            --mount "type=bind,src=$repository/scripts,dst=/scripts,readonly" \
            "$image" /stage/tooling/bin/python -Bm bandit -r /src /scripts \
                -f json -o /evidence/bandit-expanded.json
        ;;
    dependencies)
        status=0
        for profile in "${profiles_to_install[@]}"; do
            "${container[@]}" --network bridge "$image" /stage/tooling/bin/python -Bm pip_audit \
                --path "/stage/$profile/lib/python3.12/site-packages" --vulnerability-service pypi \
                --format json --output "/evidence/$profile-pip-audit.json" --progress-spinner off \
                --timeout 15 --strict && audit_status=0 || audit_status=$?
            printf '%s\n' "$audit_status" > "$output/$profile-pip-audit.exit"
            if (( audit_status != 0 )); then
                status=1
            fi
        done
        exit "$status"
        ;;
esac
