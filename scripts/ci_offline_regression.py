"""Bind the CI regression to the accepted Package 04B.2 I4 inventory."""

from collections import Counter
import hashlib
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest


EXPECTED_COUNT = 5054
# Sorted node IDs, one per line with a final LF. Source is the I4 Owner
# collection.log (SHA-256 127fa636c657f58d09c6d49fcaf9fd14bc0e09f9408b00ceb82e21fea9e59bc1).
EXPECTED_SHA256 = "e819c3a9df89f407eaedf4a8326152443883d96a274393a6a20a4ed3734b9854"


class Execution:
    def __init__(self):
        self.passed = Counter()

    def pytest_runtest_logreport(self, report):
        if report.passed and not hasattr(report, "wasxfail"):
            self.passed[report.nodeid, report.when] += 1


def pytest_addoption(parser):
    parser.addoption("--citymind-ci-inventory", type=Path, required=True)


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtestloop(session):
    identities = [item.nodeid for item in session.items]
    raw = ("\n".join(sorted(identities)) + "\n").encode("utf-8")
    with session.config.getoption("--citymind-ci-inventory").open("xb") as stream:
        stream.write(raw)
    if (len(identities) != EXPECTED_COUNT or len(set(identities)) != EXPECTED_COUNT
            or hashlib.sha256(raw).hexdigest() != EXPECTED_SHA256 or session.testsfailed):
        raise pytest.UsageError("offline regression differs from the accepted I4 inventory")
    execution = Execution()
    plugins = session.config.pluginmanager
    plugins.register(execution)
    try:
        result = yield
    finally:
        plugins.unregister(execution)
    expected = Counter((node, phase) for node in identities for phase in ("setup", "call", "teardown"))
    if execution.passed != expected:
        raise pytest.UsageError("offline regression did not pass all three phases for each accepted identity")
    return result


class JUnitTreeBuilder(ET.TreeBuilder):
    def doctype(self, name, public_id, system_id):
        raise ET.ParseError("DOCTYPE is forbidden in offline regression evidence")


def verify_junit(path):
    parser = ET.XMLParser(target=JUnitTreeBuilder())
    suites = ET.parse(path, parser=parser).findall("./testsuite")
    tests = [case for suite in suites for case in suite.findall("./testcase")]
    if (len(tests) != EXPECTED_COUNT
            or any(case.find(name) is not None for case in tests for name in ("error", "failure", "skipped"))):
        raise SystemExit("offline regression did not pass every accepted identity")


if __name__ == "__main__":
    import sys

    verify_junit(sys.argv[1])
