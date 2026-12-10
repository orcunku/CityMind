#!/usr/bin/env bash
# Retrieve the signed Debian compiler closure for the unchanged native fixtures.
set -euo pipefail
umask 077
image=$1
packages=$2
mkdir -m 700 -- "$packages"
docker run --rm --pull never --platform linux/amd64 --network bridge \
    --security-opt no-new-privileges --pids-limit 96 --memory 1g \
    --mount "type=bind,src=$packages,dst=/packages" "$image" /bin/bash -euc '
        sed -i "s@http://deb.debian.org@https://deb.debian.org@g" /etc/apt/sources.list.d/debian.sources
        apt-get -o Acquire::Retries=0 -o Acquire::https::Timeout=15 update
        apt-get -o Acquire::Retries=0 -o Acquire::https::Timeout=15 -o Dir::Cache::archives=/packages \
            --yes --download-only --no-install-recommends install gcc libc6-dev
        sha256sum /var/lib/apt/lists/*InRelease
    '
(
    cd "$packages"
    sha256sum ./*.deb
)
