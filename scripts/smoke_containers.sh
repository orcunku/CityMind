#!/usr/bin/env bash
# Run only against prebuilt CityMind images and disposable local storage.
set -euo pipefail

repository=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
scratch=$(mktemp -d)
export COMPOSE_PROJECT_NAME="citymind-smoke-$(openssl rand -hex 8)"
export CITYMIND_API_VIEWER_KEY="$(openssl rand -hex 32)"
export CITYMIND_API_OPERATOR_KEY="$(openssl rand -hex 32)"

mkdir "$scratch/reports" "$scratch/evaluation"
cat > "$scratch/compose.smoke.yaml" <<'YAML'
services:
  dashboard:
    ports: !reset []
networks:
  citymind_frontend:
    internal: true
volumes:
  citymind_data:
    external: false
    name: ${COMPOSE_PROJECT_NAME}_data
  citymind_dashboard_audit:
    name: ${COMPOSE_PROJECT_NAME}_dashboard_audit
YAML

compose=(docker compose --env-file /dev/null --project-directory "$scratch"
    -f "$repository/compose.yaml" -f "$scratch/compose.smoke.yaml")

cleanup() {
    local status=$?
    if (( status != 0 )); then
        "${compose[@]}" logs --no-color --tail 100 || true
    fi
    "${compose[@]}" down --volumes || status=1
    rm -rf -- "$scratch"
    exit "$status"
}
trap cleanup EXIT

"${compose[@]}" config --quiet
"${compose[@]}" up --no-build --pull never --wait --wait-timeout 120
for service in api dashboard; do
    container=$("${compose[@]}" ps -q "$service")
    actual_image=$(docker inspect --format '{{.Image}}' "$container")
    printf '%s image %s\n' "$service" "$actual_image"
    variable="CITYMIND_${service^^}_IMAGE_ID"
    if [[ -v "$variable" && $actual_image != "${!variable}" ]]; then
        printf '%s image identity changed before smoke\n' "$service" >&2
        exit 1
    fi
    docker inspect --format '{{json .HostConfig}}' "$container" | python3 -c '
import json
import sys
config = json.load(sys.stdin)
assert config["ReadonlyRootfs"] and not config["Privileged"]
assert {value.upper() for value in config["CapDrop"]} == {"ALL"}
assert any(value.startswith("no-new-privileges") for value in config["SecurityOpt"])
assert config["PidsLimit"] > 0
'
    "${compose[@]}" exec -T "$service" python - <<'PY'
import errno
import socket


assert socket.getaddrinfo("api", 8000, type=socket.SOCK_STREAM)
for family, address in [(socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")]:
    # UDP connect asks the kernel to resolve the route without sending data.
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect((address, 443))
        except OSError as error:
            assert error.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH}
        else:
            raise AssertionError(f"external route available for address family {family}")
PY
done

"${compose[@]}" exec -T api python - <<'PY'
import json
import os
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener


client = build_opener(ProxyHandler({}))
url = "http://127.0.0.1:8000/api/v1/incidents?limit=1"
try:
    client.open(url, timeout=3).close()
except HTTPError as error:
    with error:
        assert error.code == 401
else:
    raise AssertionError("incident history admitted an unauthenticated request")

for role in ("VIEWER", "OPERATOR"):
    request = Request(url, headers={"X-API-Key": os.environ[f"CITYMIND_API_{role}_KEY"]})
    with client.open(request, timeout=3) as response:
        assert response.status == 200
        assert json.load(response) == {"count": 0, "incidents": []}
print("Incident history rejected anonymous access and admitted both authenticated roles")
PY

"${compose[@]}" exec -T dashboard python - <<'PY'
import json
import os
import stat
from pathlib import Path

from streamlit.testing.v1 import AppTest


dashboard = Path("src/citymind/dashboard")
workspace = AppTest.from_file(str(dashboard / "app.py"), default_timeout=30).run()
assert not workspace.exception and not workspace.error
assert any(item.value == "Backend connected" for item in workspace.success)
assert any(item.label == "Measurements" for item in workspace.metric)

for page in ("Air Quality", "Anomalies", "Incidents", "Investigations", "Observability", "Multi-City"):
    workspace.button(key=f"nav_{page}").click().run()
    assert not workspace.exception and not workspace.error, page
    assert workspace.session_state.workspace_page == page
assert workspace.title[0].value == "Multi-City Control Center"

demo_path = str(dashboard / "demo_app.py")
os.environ.pop("CITYMIND_OFFLINE_DEMO", None)
blocked = AppTest.from_file(demo_path, default_timeout=30).run()
assert not blocked.exception
assert blocked.error[0].value == "Offline demonstration is disabled."

os.environ["CITYMIND_OFFLINE_DEMO"] = "1"
demo = AppTest.from_file(demo_path, default_timeout=30).run()
try:
    assert not demo.exception and not demo.error
    demo.selectbox[0].set_value("barcelona")
    demo.button[0].click().run()
    assert not demo.exception and not demo.error
    demo.button[2].click().run()
    assert not demo.exception and not demo.error
    result = demo.session_state["citymind_demo_result"]
    cities = {city["city_id"]: city for city in result["cities"]}
    assert cities["barcelona"]["status"] == "success"
    assert cities["vienna"]["reason"] == "city_inactive"
    assert result["reserved_units"] == 2
    assert result["network_authorized"] is False
    audit = Path("/app/data/audit/audit.jsonl")
    info = audit.stat()
    assert info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600
    entries = [json.loads(line) for line in audit.read_text().splitlines()]
    assert entries and all(isinstance(event, dict) for event in entries)
    print("Dashboard synthetic demo wrote private structured audit events")
finally:
    if "citymind_isolated_demo" in demo.session_state:
        demo.session_state["citymind_isolated_demo"].close()
PY
