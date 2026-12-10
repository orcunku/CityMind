#!/usr/bin/env bash
# Stage the same locked wheel selections on a fresh CI runner.
set -euo pipefail
umask 077

repository=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
staging=$1
image=python@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d
locks="$repository/requirements/locks/linux-amd64-cp312"

mkdir -m 700 -- "$staging"
mkdir "$staging/downloads"
docker pull --platform linux/amd64 "$image"
for profile in test tooling; do
    depot="$staging/downloads/$profile"
    mkdir "$depot"
    docker run --rm --pull never --platform linux/amd64 --network bridge --read-only --cap-drop ALL \
        --security-opt no-new-privileges --pids-limit 64 --memory 1536m \
        --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,noexec,nosuid,size=768m \
        --mount "type=bind,src=$depot,dst=/wheels" \
        --mount "type=bind,src=$locks/$profile.lock,dst=/profile.lock,readonly" \
        --env PIP_CONFIG_FILE=/dev/null --env HOME=/tmp "$image" \
        python -Im pip --isolated --disable-pip-version-check --no-cache-dir download --progress-bar off \
            --timeout 20 --retries 0 --index-url https://pypi.org/simple --require-hashes \
            --only-binary=:all: --no-deps --dest /wheels -r /profile.lock
done
env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/python3 -sEB "$repository/scripts/stage_verified_wheels.py" \
    "$locks" "$staging/downloads" "$staging/profiles"
for profile in test runtime-api runtime-dashboard tooling; do
    cmp "$locks/$profile.wheels.json" "$staging/profiles/$profile/wheel-manifest.json"
done
