#!/usr/bin/env bash
# Run the accepted I4 and Package 04 hardening suites in the locked test environment.
set -euo pipefail
umask 077
repository=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
test_profile=$1
output=$2
image=$3
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
docker run --rm --pull never --platform linux/amd64 --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 256 --memory 3g \
    --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,noexec,nosuid,size=768m \
    --tmpfs /fixture-artifacts:rw,exec,nosuid,nodev,size=512m \
    --mount "type=bind,src=$repository,dst=/checkout,readonly" \
    --mount "type=bind,src=$test_profile,dst=/verified,readonly" \
    --mount "type=bind,src=$scratch,dst=/runtime" \
    --mount "type=bind,src=$output,dst=/evidence" --workdir /checkout \
    --env PATH=/usr/local/bin:/usr/bin:/bin --env HOME=/tmp --env TMPDIR=/fixture-artifacts \
    --env PIP_CONFIG_FILE=/dev/null \
    --env OPENBLAS_NUM_THREADS=1 --env OMP_NUM_THREADS=1 --env MKL_NUM_THREADS=1 --env NUMEXPR_NUM_THREADS=1 \
    --env PYTHONPATH=/checkout/src:/checkout/scripts --env PYTHON_DOTENV_DISABLED=1 \
    --env PYTHONDONTWRITEBYTECODE=1 --env CITYMIND_OBSERVABILITY_ENABLED=false \
    --env CITYMIND_SECURITY_EVAL_ENABLED=false --env HF_HUB_OFFLINE=1 --env TRANSFORMERS_OFFLINE=1 \
    --env HF_DATASETS_OFFLINE=1 --env ANONYMIZED_TELEMETRY=False --env HF_HUB_DISABLE_TELEMETRY=1 \
    "$image" /bin/bash -euc '
        umask 077
        python -ISB -c "import socket; assert socket.if_nameindex() == [(1, \"lo\")]; assert len(open(\"/proc/net/route\").read().splitlines()) == 1"
        python -m venv --without-pip /runtime
        python -Im pip --isolated --python /runtime install --no-index --disable-pip-version-check \
            --require-hashes --no-deps --only-binary=:all: --no-compile --find-links /verified/wheels -r /verified/profile.lock
        python -Im pip --isolated --python /runtime check
        /runtime/bin/python -B -m pytest tests --rootdir=tests --ignore=tests/evidence --ignore=tests/hardening \
            -p no:cacheprovider -p ci_offline_regression -q --tb=short -W error -o junit_family=xunit1 \
            --basetemp=/fixture-artifacts/pytest \
            --citymind-ci-inventory=/evidence/citymind-offline-inventory.txt --junitxml=/evidence/citymind-offline-tests.xml
        /runtime/bin/python -IB scripts/ci_offline_regression.py /evidence/citymind-offline-tests.xml
        /runtime/bin/python -B -m pytest tests/hardening -p no:cacheprovider -q --tb=short -W error \
            --junitxml=/evidence/citymind-hardening-tests.xml
    '
