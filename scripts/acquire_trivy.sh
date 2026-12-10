#!/bin/bash
set -euo pipefail
umask 077
work=$1
cd "$work/tools"
release=https://github.com/aquasecurity/trivy/releases/download/v0.77.0
checksums=trivy_0.77.0_checksums.txt
archive=trivy_0.77.0_Linux-64bit.tar.gz
fetch=(curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https'
    --connect-timeout 12 --max-time 100)
"${fetch[@]}" --max-filesize 16384 --output "$checksums" "$release/$checksums"
printf '%s  %s\n' 8bae635124385ea8e63dfbf5308ea30df8de6326a01be38368360b67de65977a "$checksums" | sha256sum --check --strict
hash=$(awk -v file="$archive" '$2 == file { print $1 }' "$checksums")
[[ $hash =~ ^[0-9a-f]{64}$ ]]
"${fetch[@]}" --max-filesize 100000000 --output "$archive" "$release/$archive"
printf '%s  %s\n' "$hash" "$archive" | sha256sum --check --strict
tar -xOzf "$archive" -- trivy > trivy
chmod 500 trivy
sha256sum trivy
./trivy --version
