"""Observe the approved pytest workload and fail before any unexpected item runs."""

import json
from pathlib import Path
import sys

import pytest

LEDGER_LIMIT = 1024 * 1024


def pytest_addoption(parser):
    parser.addoption("--citymind-control", required=True)


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config):
    control_path = Path(config.getoption("--citymind-control"))
    with control_path.open("rb") as stream:
        raw = stream.read(LEDGER_LIMIT + 1)
    if len(raw) > LEDGER_LIMIT:
        raise pytest.UsageError("oversized CityMind phase control")
    config.pluginmanager.register(Workload(config, json.loads(raw)), "citymind-workload")


class Workload:
    def __init__(self, config, control):
        self.config = config
        self.control = control
        self.order = []
        self.events = []
        self.problems = []
        self.registrations = []
        self.snapshot = None
        self.collection_finished = False
        self.terminal = None

    def pytest_plugin_registered(self, plugin, plugin_name, manager):
        self.registrations.append(self.plugin_origin(plugin_name, plugin))
        if self.snapshot is not None:
            self.problems.append(["late_registration", plugin_name])
            raise pytest.UsageError("plugin registered after collection identity was pinned")

    def plugin_origin(self, name, plugin):
        if plugin is self.config.pluginmanager and name == str(id(plugin)):
            name = "<pytest-plugin-manager>"
        module = getattr(plugin, "__module__", type(plugin).__module__)
        origin = getattr(plugin, "__file__", getattr(sys.modules.get(module), "__file__", None))
        identity = getattr(plugin, "__name__", type(plugin).__qualname__)
        return [name, identity, str(Path(origin).resolve()) if origin else None]

    def current_config(self):
        manager = self.config.pluginmanager
        active = sorted(
            (self.plugin_origin(name, plugin) for name, plugin in manager.list_name_plugin() if plugin),
            key=lambda row: row[0],
        )
        return {
            "root": str(self.config.rootpath),
            "ini": str(self.config.inipath) if self.config.inipath else None,
            "ini_values": {name: self.config.getini(name) for name in (
                "addopts", "python_files", "python_classes", "python_functions",
                "pythonpath", "required_plugins", "filterwarnings", "testpaths",
            )},
            "import_mode": self.config.getoption("importmode"),
            "confcutdir": self.config.getoption("confcutdir"),
            "python_path": sys.path,
            "plugins": active,
            "entry_points": sorted([dist.project_name, dist.version]
                                   for _, dist in manager.list_plugin_distinfo()),
            "registration_order": self.registrations.copy(),
        }

    def check(self, condition, message):
        if not condition:
            raise pytest.UsageError(message)

    def pytest_collectreport(self, report):
        if not report.passed:
            self.problems.append(["collection", report.nodeid, report.outcome])

    def pytest_warning_recorded(self, warning_message, when, nodeid, location):
        self.problems.append(["warning", when, nodeid])

    def pytest_deselected(self, items):
        self.problems.append(["deselected", len(items)])

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_collection_finish(self, session):
        yield
        self.collection_finished = True

    def identity(self, item):
        file = Path(item.path).resolve()
        target = Path(self.control["file"])
        self.check(file == target, "unexpected test origin")
        expected_prefix = target.name + "::"
        self.check(item.nodeid.startswith(expected_prefix), "unexpected pytest node ID format")
        return self.control["canonical_file"] + item.nodeid[len(target.name):]

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_runtestloop(self, session):
        self.order = [self.identity(item) for item in session.items]
        self.snapshot = self.current_config()
        self.check(self.collection_finished and not self.problems and not session.testsfailed,
                   "collection was incomplete or reported errors")
        self.check(session.config.option.collectonly == (self.control["phase"] == "collection"),
                   "unexpected collection mode")
        self.check(len(self.order) == len(set(self.order))
                   and set(self.order) == set(self.control["inventory"]),
                   "pytest membership differs from the release inventory")
        if self.control.get("discover_configuration"):
            self.check(session.config.option.collectonly
                       and self.snapshot["root"] == str(Path(self.control["file"]).parent)
                       and self.snapshot["ini"] is None
                       and self.snapshot["entry_points"] == [["anyio", "4.16.0"], ["langsmith", "0.16.10"]],
                       "unexpected baseline configuration")
        else:
            self.check(self.snapshot == self.control["configuration"],
                       "pytest configuration or plugin registration differs from the release")
        if not session.config.option.collectonly:
            self.check(self.order == self.control["order"], "pytest collection order changed")
        return (yield)

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_runtest_protocol(self, item, nextitem):
        index, partial = divmod(len(self.events), 5)
        self.check(self.control["phase"] == "execution" and not partial
                   and index < len(self.order) and self.identity(item) == self.order[index]
                   and not self.problems and self.current_config() == self.snapshot,
                   "unexpected test execution state")
        return (yield)

    def pytest_runtest_logstart(self, nodeid, location):
        self.events.append([nodeid, "start", True])

    def pytest_runtest_logreport(self, report):
        passed = report.passed and not hasattr(report, "wasxfail")
        self.events.append([report.nodeid, report.when, passed])

    def pytest_runtest_logfinish(self, nodeid, location):
        self.events.append([nodeid, "finish", True])

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_sessionfinish(self, session, exitstatus):
        yield
        self.terminal = int(session.exitstatus)

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_unconfigure(self, config):
        yield
        payload = {
            "order": self.order,
            "configuration": self.snapshot,
            "final_configuration": self.current_config(),
            "events": self.events,
            "problems": self.problems,
            "pytest_exit": self.terminal,
        }
        raw = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
        if len(raw) > LEDGER_LIMIT:
            raise pytest.UsageError("oversized CityMind pytest evidence")
        with Path(self.control["ledger"]).open("xb") as stream:
            stream.write(raw)
