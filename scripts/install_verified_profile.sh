#!/usr/bin/env bash
# Install the profile mounted by the verified image builder.
set -euo pipefail

profile=$1
version=$2
pin=$3
test "$(python -ISB -c 'import platform; print(platform.python_version())')" = "$version"
site="/opt/venv/lib/python${version%.*}/site-packages"
verify=(python -ISB /build/verify_supply_chain.py
    --expected-profile "$profile" --lock /verified/profile.lock
    --wheel-manifest /verified/wheel-manifest.json --wheel-manifest-sha256 "$pin"
    --wheelhouse /verified/wheels)

"${verify[@]}" --sbom /tmp/citymind-selected-wheels.json
python -m venv --without-pip /opt/venv
python -m pip --isolated --python /opt/venv install --no-index --require-hashes \
    --only-binary=:all: --no-deps --no-compile --find-links /verified/wheels -r /verified/profile.lock
python -m pip --isolated --python /opt/venv check
"${verify[@]}" --installed "$site" --sbom /tmp/citymind-installed-wheels.json
