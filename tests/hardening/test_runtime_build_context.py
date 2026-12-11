"""Offline checks for the subset of COPY and ignore syntax used by the runtime builds."""

import re
import shlex
from pathlib import Path, PurePosixPath

import pytest


ROOT = Path(__file__).resolve().parents[2]
POLICY = "requirements/locks/bookworm-runtime-amd64"
DEBIAN_SOURCES = {
    f"{POLICY}/deb-closure.sha256",
    f"{POLICY}/fixed-targets.tsv",
    "scripts/install_runtime_debian.py",
}


def ignore_rules():
    # Approximation for the repository's literals, * and **. BuildKit remains
    # authoritative for actual build-context filtering and traversal.
    for line in (ROOT / ".dockerignore").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        pattern = line.removeprefix("!").rstrip("/")
        assert re.fullmatch(r"[\w./*-]+", pattern)
        glob = {"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*"}
        regex = "".join(glob.get(token, re.escape(token))
                        for token in re.findall(r"\*\*/|\*\*|\*|.", pattern))
        yield line.startswith("!"), re.compile(regex)


def included(path, rules):
    source = PurePosixPath(path)
    candidates = [str(candidate) for candidate in (source, *source.parents[:-1])]
    allowed = True
    for include, pattern in rules:
        if any(pattern.fullmatch(candidate) for candidate in candidates):
            allowed = include
    return allowed


@pytest.mark.parametrize("dockerfile", ["Dockerfile.api", "Dockerfile.dashboard"])
def test_runtime_copy_sources(dockerfile):
    rules = list(ignore_rules())
    dockerfile_text = (ROOT / dockerfile).read_text().replace("\\\n", " ")
    sources = set()
    for line in dockerfile_text.splitlines():
        if not line.lstrip().upper().startswith("COPY "):
            continue
        instruction = shlex.split(line)
        if any(token.startswith("--from=") for token in instruction):
            continue
        assert "[" not in line  # The runtime Dockerfiles use shell-form COPY.
        sources.update(token.rstrip("/") for token in instruction[1:-1]
                       if not token.startswith("--"))

    assert {source for source in sources
            if source.startswith("requirements/") or source == "scripts/install_runtime_debian.py"
            } == DEBIAN_SOURCES
    for source in sources:
        assert (ROOT / source).exists(), source
        for parent in (PurePosixPath(source), *PurePosixPath(source).parents[:-1]):
            assert included(parent, rules), str(parent)
    assert included("src/citymind/main.py", rules)


def test_runtime_context_excludes_sensitive_and_unrelated_paths():
    rules = list(ignore_rules())
    excluded = (
        ".env", ".env.example", ".aws/credentials", ".git/config",
        ".local-reports/audit.md", "reports/evidence.json", ".venv/bin/python",
        "data/local.db", "data/dataset.csv", "dist/app.whl",
        "src/citymind/.env", "src/citymind/secrets/credentials.py",
        "src/citymind/venv/lib/site.py", "src/citymind/__pycache__/main.pyc",
        "src/citymind/data/local.sqlite", "src/citymind/data/dataset.py",
        "requirements/extra.txt", "requirements/locks/other.lock",
        f"{POLICY}/unexpected.deb", f"{POLICY}/nested/fixed-targets.tsv",
        "scripts/build_verified_images.sh", "scripts/local/extra.py",
        "tests/hardening/test_runtime_build_context.py",
    )
    for path in excluded:
        assert not included(path, rules), path
