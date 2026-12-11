"""CITYMIND read-only Azure cost protection audit."""

import json
import math
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from cloud_quota_metrics import collect_monthly_usage
from cloud_billing_evidence import collect_billing_evidence

ROOT = Path(__file__).resolve().parent

RESOURCE_GROUP = "rg-citymind-dev"
REGISTRY = "citymindregistry"
BUDGET_NAME = "citymind-zero-cost-guard"

WARNING_RATIO = 0.50
BLOCK_RATIO = 0.75

CPU_FREE_QUOTA = 180_000
MEMORY_FREE_QUOTA = 360_000
REQUEST_FREE_QUOTA = 2_000_000

MAX_DEMO_MINUTES = 15
MONTHLY_DEMO_MINUTES = 300

EXPECTED_RESOURCES = {
    ("rg-citymind-dev", "citymindregistry",
     "microsoft.containerregistry/registries"),
    ("rg-citymind-dev", "id-citymind-dev",
     "microsoft.managedidentity/userassignedidentities"),
    ("rg-citymind-dev", "cae-citymind-standard",
     "microsoft.app/managedenvironments"),
    ("rg-citymind-dev", "ca-citymind-api-v2",
     "microsoft.app/containerapps"),
    ("rg-citymind-dev", "ca-citymind-dashboard-v2",
     "microsoft.app/containerapps"),
    ("rg-copilot", "copilot-env",
     "microsoft.app/managedenvironments"),
    ("rg-copilot", "copilot-api",
     "microsoft.app/containerapps"),
    ("rg-aviation-copilot", "aviation-copilot-orcun",
     "microsoft.search/searchservices"),
}

def azure_query(*args):
    result = subprocess.run(
        ["/usr/bin/az", *args, "--output", "json",
         "--only-show-errors"],
        capture_output=True,
        text=True,
        timeout=90,
        check=True,
    )
    return json.loads(result.stdout)

def numeric(value):
    if isinstance(value, bool):
        raise ValueError("Invalid numeric value")

    if not isinstance(value, (int, float)):
        raise ValueError("Numeric value required")

    if not math.isfinite(value) or value < 0:
        raise ValueError("Invalid usage value")

    return float(value)

def quota_status(used, limit):
    used = numeric(used)
    limit = numeric(limit)

    if limit <= 0:
        raise ValueError("Invalid quota limit")

    ratio = used / limit

    if ratio >= BLOCK_RATIO:
        return "BLOCK", ratio

    if ratio >= WARNING_RATIO:
        return "WARNING", ratio

    return "PASS", ratio

class CostGuard:

    def __init__(self):
        self.checks = []
        self.subscription = None

    def record(self, name, status, **details):
        self.checks.append({
            "check": name,
            "status": status,
            **details,
        })

    def check(self, name, condition):
        self.record(
            name,
            "PASS" if condition else "BLOCK"
        )

    def query(self, *args):
        return azure_query(
            *args,
            "--subscription", self.subscription
        )

    def audit_subscription(self):
        self.subscription = azure_query(
            "account", "show", "--query", "id"
        )

        data = self.query(
            "rest", "--method", "get",
            "--url",
            "https://management.azure.com"
            f"/subscriptions/{self.subscription}"
            "?api-version=2022-12-01",
        )

        policies = data["subscriptionPolicies"]

        self.check(
            "Subscription enabled",
            data["state"] == "Enabled"
        )

        self.check(
            "Azure for Students",
            policies["quotaId"] ==
            "AzureForStudents_2018-01-01"
        )

        self.check(
            "Spending limit enabled",
            policies["spendingLimit"] == "On"
        )

    def audit_budget(self):
        data = self.query(
            "rest", "--method", "get",
            "--url",
            "https://management.azure.com"
            f"/subscriptions/{self.subscription}"
            "/providers/Microsoft.Consumption"
            f"/budgets/{BUDGET_NAME}"
            "?api-version=2023-05-01",
            "--query",
            "{amount:properties.amount,"
            "timeGrain:properties.timeGrain,"
            "currentSpend:properties.currentSpend,"
            "notifications:properties.notifications}",
        )

        spend = numeric(data["currentSpend"]["amount"])

        self.check(
            "Monthly EUR 1 budget",
            numeric(data["amount"]) == 1
            and data["timeGrain"] == "Monthly"
            and data["currentSpend"]["unit"] == "EUR"
        )

        self.record(
            "Reported spend",
            "PASS" if spend == 0 else "BLOCK",
            amount_eur=spend,
        )

        required = {
            ("Actual", 1),
            ("Actual", 10),
            ("Actual", 100),
            ("Forecasted", 50),
        }

        configured = {
            (item["thresholdType"], item["threshold"])
            for item in data["notifications"].values()
            if item.get("enabled") is True
            and item.get("operator") == "GreaterThan"
            and item.get("contactEmails")
        }

        self.check(
            "Required budget email alerts",
            required.issubset(configured)
        )

    def audit_inventory(self):
        resources = self.query(
            "resource", "list",
            "--query",
            "[].{name:name,group:resourceGroup,type:type}",
        )

        actual = {
            (item["group"], item["name"],
             item["type"].lower())
            for item in resources
        }

        self.record(
            "Subscription resource inventory",
            "PASS" if actual == EXPECTED_RESOURCES
            else "BLOCK",
            resource_count=len(actual),
            unexpected_count=len(
                actual - EXPECTED_RESOURCES
            ),
            missing_count=len(
                EXPECTED_RESOURCES - actual
            ),
        )

    def audit_registry(self):
        data = self.query(
            "acr", "show",
            "--name", REGISTRY,
            "--resource-group", RESOURCE_GROUP,
            "--query",
            "{sku:sku.name,"
            "state:provisioningState,"
            "admin:adminUserEnabled}",
        )

        self.check(
            "ACR configuration",
            data["sku"] == "Standard"
            and data["state"] == "Succeeded"
            and data["admin"] is False
        )

        usage = self.query(
            "acr", "show-usage",
            "--name", REGISTRY,
            "--resource-group", RESOURCE_GROUP,
            "--query",
            "value[?name=='Size'] | [0]",
        )

        status, ratio = quota_status(
            usage["currentValue"],
            usage["limit"],
        )

        self.record(
            "ACR included storage capacity",
            status,
            used_bytes=usage["currentValue"],
            limit_bytes=usage["limit"],
            percent=round(ratio * 100, 6),
        )

    def audit_other_projects(self):
        env = self.query(
            "containerapp", "env", "show",
            "--name", "copilot-env",
            "--resource-group", "rg-copilot",
            "--query",
            "{state:properties.provisioningState,"
            "logging:properties.appLogsConfiguration,"
            "profiles:properties.workloadProfiles}",
        )

        logging = env["logging"]
        profiles = env["profiles"]

        self.check(
            "Copilot environment cost configuration",
            env["state"] == "Succeeded"
            and logging["destination"] in (None, "none")
            and logging["logAnalyticsConfiguration"] is None
            and len(profiles) == 1
            and profiles[0]["workloadProfileType"]
            == "Consumption"
        )

        search = self.query(
            "resource", "show",
            "--name", "aviation-copilot-orcun",
            "--resource-group", "rg-aviation-copilot",
            "--resource-type",
            "Microsoft.Search/searchServices",
            "--query", "sku.name",
        )

        self.check(
            "Aviation Search free SKU",
            search == "free"
        )

        replicas = self.query(
            "containerapp", "replica", "list",
            "--name", "copilot-api",
            "--resource-group", "rg-copilot",
        )

        self.check(
            "Copilot has no reported active replicas",
            isinstance(replicas, list)
            and len(replicas) == 0
        )

    def audit_billing_evidence(self):
        evidence = collect_billing_evidence(
            self.query,
            self.subscription,
        )

        self.record(
            "Reported monthly billing evidence",
            evidence["status"],
            records=evidence["records"],
            currency=evidence["currency"],
            reported_cost_eur=evidence["reported_cost_eur"],
            positive_cost_records=evidence["positive_cost_records"],
            unexpected_meters=evidence["unexpected_meters"],
            nonzero_price_records=evidence["nonzero_price_records"],
            acr_unit_days=evidence["acr_unit_days"],
            acr_monthly_limit=evidence["acr_monthly_limit"],
            acr_percent=evidence["acr_percent"],
            search_free_hours=evidence["search_free_hours"],
            latest_usage_date=evidence["latest_usage_date"],
            evidence_age_days=evidence["evidence_age_days"],
            billing_complete=False,
            entitlement_verified=False,
            reasons=evidence["reasons"],
        )

    def audit_monthly_quota(self):
        usage = collect_monthly_usage(self.query)

        quotas = (
            (
                "Monthly estimated CPU usage",
                usage["cpu_seconds"],
                CPU_FREE_QUOTA,
            ),
            (
                "Monthly estimated memory usage",
                usage["memory_seconds"],
                MEMORY_FREE_QUOTA,
            ),
            (
                "Monthly platform HTTP requests",
                usage["requests"],
                REQUEST_FREE_QUOTA,
            ),
        )

        for name, used, limit in quotas:
            status, ratio = quota_status(used, limit)

            self.record(
                name,
                status,
                used=used,
                limit=limit,
                percent=round(ratio * 100, 6),
                billing_verified=False,
                period_start=usage["start"],
                period_end=usage["end"],
            )

    def audit_health(self):
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "cloud_health_check.py"),
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )

        report = json.loads(result.stdout)

        self.check(
            "CityMind infrastructure health",
            result.returncode == 0
            and report["status"] == "PASS"
            and report["total"] == 23
            and report["passed"] == 23
            and report["failed"] == 0
        )

    def run(self):
        audits = [
            self.audit_subscription,
            self.audit_budget,
            self.audit_inventory,
            self.audit_registry,
            self.audit_other_projects,
            self.audit_health,
            self.audit_monthly_quota,
            self.audit_billing_evidence,
        ]

        for audit in audits:
            try:
                audit()
            except Exception as exc:
                self.record(
                    audit.__name__,
                    "BLOCK",
                    error_type=type(exc).__name__,
                )

                if audit == self.audit_subscription:
                    break

        # These protections are not implemented yet.
        # Never approve a demo based on incomplete evidence.

        self.record(
            "Free service entitlement verification",
            "BLOCK",
            reason="Automated billing evidence unavailable",
        )

        self.record(
            "Demo session enforcement",
            "BLOCK",
            reason="Session protection not implemented",
        )

        return self.report()

    def report(self):
        passed = sum(
            c["status"] == "PASS" for c in self.checks
        )

        warnings = sum(
            c["status"] == "WARNING" for c in self.checks
        )

        blocked = sum(
            c["status"] == "BLOCK" for c in self.checks
        )

        return {
            "project": "CITYMIND",
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "mode": "read-only-cost-audit",
            "status": "BLOCK" if blocked else (
                "WARNING" if warnings else "PASS"
            ),
            "demo_allowed": blocked == 0 and warnings == 0,
            "total": len(self.checks),
            "passed": passed,
            "warnings": warnings,
            "blocked": blocked,
            "checks": self.checks,
        }

def main():
    report = CostGuard().run()

    print(json.dumps(report, indent=2))

    return 0 if report["demo_allowed"] else 1

if __name__ == "__main__":
    sys.exit(main())
