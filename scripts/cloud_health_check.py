"""CITYMIND read-only Azure infrastructure health audit."""

import json
import subprocess
import sys
from datetime import datetime, timezone


RESOURCE_GROUP = "rg-citymind-dev"
ENVIRONMENT = "cae-citymind-standard"
API = "ca-citymind-api-v2"
DASHBOARD = "ca-citymind-dashboard-v2"

checks = []


def azure_query(*args):
    result = subprocess.run(
        ["/usr/bin/az", *args, "--output", "json"],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return json.loads(result.stdout)


def check(name, condition):
    checks.append({
        "check": name,
        "status": "PASS" if condition else "FAIL",
    })


def audit_app(app, external, cpu, memory):
    data = azure_query(
        "containerapp", "show",
        "--name", app,
        "--resource-group", RESOURCE_GROUP,
        "--query",
        "{state:properties.provisioningState,"
        "status:properties.runningStatus,"
        "scale:properties.template.scale,"
        "ingress:properties.configuration.ingress,"
        "resources:properties.template.containers[0].resources}",
    )

    scale = data["scale"]
    ingress = data["ingress"]
    resources = data["resources"]

    check(f"{app}: provisioning",
          data["state"] == "Succeeded")

    check(f"{app}: on-demand stopped",
          data["status"] == "Stopped")

    check(f"{app}: minimum replicas",
          scale["minReplicas"] == 0)

    check(f"{app}: maximum replicas",
          scale["maxReplicas"] == 1)

    check(f"{app}: ingress policy",
          ingress["external"] is external)

    check(f"{app}: HTTPS policy",
          ingress.get("allowInsecure") is False)

    check(f"{app}: CPU allocation",
          resources["cpu"] == cpu)

    check(f"{app}: memory allocation",
          resources["memory"] == memory)


def audit_environment():
    data = azure_query(
        "containerapp", "env", "show",
        "--name", ENVIRONMENT,
        "--resource-group", RESOURCE_GROUP,
        "--query",
        "{state:properties.provisioningState,"
        "logging:properties.appLogsConfiguration,"
        "profiles:properties.workloadProfiles}",
    )

    check("Environment: provisioning",
          data["state"] == "Succeeded")

    profiles = data.get("profiles") or []

    check("Environment: consumption only",
          len(profiles) == 1 and
          profiles[0]["workloadProfileType"] == "Consumption")

    logging = data.get("logging") or {}

    check("Environment: log collection disabled",
          logging.get("destination") in (None, "none") and
          logging.get("logAnalyticsConfiguration") is None)


def audit_authentication():
    data = azure_query(
        "containerapp", "auth", "show",
        "--name", DASHBOARD,
        "--resource-group", RESOURCE_GROUP,
        "--query",
        "{enabled:platform.enabled,"
        "provider:globalValidation.redirectToProvider,"
        "https:httpSettings.requireHttps,"
        "action:globalValidation.unauthenticatedClientAction}",
    )

    check("Authentication: enabled",
          data["enabled"] is True)

    check("Authentication: Google provider",
          data["provider"].lower() == "google")

    check("Authentication: HTTPS required",
          data["https"] is True)

    check("Authentication: anonymous redirect",
          data["action"] == "RedirectToLoginPage")


def main():
    try:
        audit_app(API, False, 0.5, "1Gi")
        audit_app(DASHBOARD, True, 0.25, "0.5Gi")
        audit_environment()
        audit_authentication()

    except Exception as exc:
        checks.append({
            "check": "Audit execution",
            "status": "FAIL",
            "error_type": type(exc).__name__,
        })

    passed = sum(
        item["status"] == "PASS"
        for item in checks
    )

    failed = len(checks) - passed

    report = {
        "project": "CITYMIND",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mode": "read-only-management-audit",
        "expected_runtime": "Stopped",
        "total": len(checks),
        "passed": passed,
        "failed": failed,
        "status": "PASS" if failed == 0 else "FAIL",
        "checks": checks,
    }

    print(json.dumps(report, indent=2))

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
