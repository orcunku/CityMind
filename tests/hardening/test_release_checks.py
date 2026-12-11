"""Verify the release check commands without Docker or cloud access."""

import os
from pathlib import Path
import runpy
import subprocess
from types import SimpleNamespace

import pytest


SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


@pytest.mark.parametrize("script", ["cloud_cost_guard.py", "cloud_health_check.py"])
def test_azure_audits_use_system_cli(monkeypatch, script):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    audit = runpy.run_path(str(SCRIPTS / script))
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(stdout="{}")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert audit["azure_query"]("account", "show") == {}
    [(argv, options)] = calls
    assert argv[:3] == ["/usr/bin/az", "account", "show"]
    assert options["check"] is True
    assert not options.get("shell")


@pytest.mark.parametrize(
    ("mode", "scan_args"),
    [
        ("bandit", ["/src", "-f", "json", "-o", "/evidence/bandit.json"]),
        ("bandit-expanded", ["/src", "/scripts", "-f", "json", "-o", "/evidence/bandit-expanded.json"]),
    ],
)
def test_locked_bandit_scope_and_exit_status(tmp_path, mode, scan_args):
    docker = tmp_path / "docker"
    docker.write_text(
        '#!/bin/bash\n'
        'for arg in "$@"; do\n'
        '    if [[ $arg == bandit ]]; then\n'
        '        printf "%s\\n" "$@"\n'
        '        exit 1\n'
        '    fi\n'
        'done\n'
    )
    docker.chmod(0o700)
    result = subprocess.run(
        ["/bin/bash", str(SCRIPTS / "ci_locked_security.sh"),
         str(tmp_path / "profiles"), str(tmp_path / "evidence"), mode],
        capture_output=True, text=True, check=False,
        env={**os.environ, "PATH": f"{tmp_path}:/usr/bin:/bin", "TMPDIR": str(tmp_path)},
    )
    assert result.returncode == 1, result.stderr
    args = result.stdout.splitlines()
    assert args[args.index("--network") + 1] == "none"
    assert args[args.index("-r") + 1:] == scan_args
    scripts_mount = f"type=bind,src={SCRIPTS},dst=/scripts,readonly"
    assert (scripts_mount in args) == (mode == "bandit-expanded")
