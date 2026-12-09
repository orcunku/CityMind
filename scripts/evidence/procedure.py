"""Parse and check an externally pinned R2 procedure policy."""

from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import re


DIGEST = re.compile(r"[0-9a-f]{64}")
PROFILES = {
    "fixture": ("fixture-tests", "fixture", "dependent"),
    "isolation": ("isolation",),
    "benchmark": ("producer", "validator"),
}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def parse(data):
    def invalid(value):
        raise ValueError(f"unsupported JSON number: {value}")

    return json.loads(data, object_pairs_hook=unique_object, parse_constant=invalid)


def fields(obj, schema):
    if type(obj) is not dict or set(obj) != set(schema):
        raise ValueError(f"unexpected or missing fields, expected {sorted(schema)}")
    for name, kind in schema.items():
        accepted = kind if isinstance(kind, tuple) else (kind,)
        if type(obj[name]) not in accepted:
            raise ValueError(f"invalid type for {name}")
    return obj


def strings(items):
    if any(type(value) is not str or not value for value in items):
        raise ValueError("expected nonempty strings")


def hashes(items):
    if not items or any(
        type(name) is not str or not name or type(value) is not str or not DIGEST.fullmatch(value)
        for name, value in items.items()
    ):
        raise ValueError("expected an identity map")


def instant(value):
    """Require the UTC ISO timestamps used by the writer."""
    if type(value) is not str:
        raise ValueError("invalid timestamp type")
    try:
        result = datetime.fromisoformat(value)
    except ValueError as error:
        raise ValueError("invalid timestamp") from error
    if "T" not in value or result.utcoffset() != timedelta(0):
        raise ValueError("timestamp must be ISO UTC")
    return result


def chronology(started, ended):
    if instant(ended) < instant(started):
        raise ValueError("execution ends before it starts")


def identity(value, profile):
    schema = {
        "head": str, "branch": str, "status": list, "head_tree": str,
        "index_diff_empty": bool, "baseline": dict, "candidates": dict,
        "interpreter": dict, "executables": dict,
    }
    if profile == "benchmark":
        schema["benchmark_inputs"] = dict
    fields(value, schema)
    for name in ("head", "head_tree"):
        if not re.fullmatch(r"[a-f0-9]{40}", value[name]):
            raise ValueError(f"invalid Git identity: {name}")
    strings(value["status"])
    baseline = fields(value["baseline"], {"path": str, "sha256": str, "verified_paths": int})
    interpreter = fields(value["interpreter"], {"path": str, "realpath": str, "version": str, "sha256": str})
    if baseline["verified_paths"] != 415 or value["index_diff_empty"] is not True:
        raise ValueError("invalid baseline or staged inventory")
    for record in (baseline, interpreter):
        hashes({record["path"]: record["sha256"]})
        if not Path(record["path"]).is_absolute():
            raise ValueError("identity requires an absolute path")
    hashes(value["candidates"])
    hashes(value["executables"])
    if profile == "benchmark":
        hashes(value["benchmark_inputs"])
    return value
def load_policy(path, digest, bundle, receipt):
    if path is None or type(digest) is not str or not DIGEST.fullmatch(digest):
        raise ValueError("external procedure policy and its trusted SHA-256 are required")
    path = Path(path).resolve(strict=True)
    if any(path.is_relative_to(Path(p).resolve()) for p in (bundle, receipt)):
        raise ValueError("the policy must be outside the examined evidence")
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != digest:
        raise ValueError("procedure policy SHA-256 mismatch")
    policy = fields(parse(content), {
        "version": int, "authority": str, "repo": str, "identity": dict,
        "runners": dict, "drivers": dict, "profiles": dict,
    })
    if policy["version"] != 2 or policy["authority"] not in {"implementation-candidate", "approved"}:
        raise ValueError("unsupported procedure policy version or authority")
    hashes(policy["runners"])
    hashes(policy["drivers"])
    if policy["runners"].items() - policy["drivers"].items():
        raise ValueError("runner identities must be a subset of driver identities")
    fields(policy["identity"], dict.fromkeys(PROFILES, dict))
    for profile, value in policy["identity"].items():
        identity(value, profile)
    if not Path(policy["repo"]).is_absolute():
        raise ValueError("policy repository must be absolute")
    fields(policy["profiles"], dict.fromkeys(PROFILES, dict))
    for name, profile in policy["profiles"].items():
        fields(profile, {"commands": list, "identities": list, "count": int})
        strings(profile["identities"])
        if (name == "fixture" and (profile["count"] < 1 or profile["count"] != len(profile["identities"]))
                or name == "isolation" and (profile["count"] != 265 or profile["identities"])
                or name == "benchmark" and (profile["count"] != 0 or profile["identities"])):
            raise ValueError("invalid test coverage policy")
        if len(set(profile["identities"])) != len(profile["identities"]):
            raise ValueError("duplicate expected test identity")
        expected = PROFILES[name]
        if len(profile["commands"]) != len(expected):
            raise ValueError("incorrect policy command count")
        for spec, step in zip(profile["commands"], expected, strict=True):
            fields(spec, {"step": str, "argv": list, "environment": dict, "cwd": str})
            strings(spec["argv"])
            strings(spec["environment"].values())
            if any(not re.fullmatch(r"[A-Z_][A-Z_0-9]*", key) for key in spec["environment"]):
                raise ValueError("invalid environment name")
            for value in [*spec["argv"], spec["cwd"], *spec["environment"].values()]:
                expand(value, dict.fromkeys(("STATE", "BUNDLE", "NAMESPACE", "PRODUCER_EXIT"), "checked"))
            if spec["step"] != step:
                raise ValueError("incorrect policy step ordering")
    return policy


def expand(value, substitutions):
    return re.sub(
        r"\{([A-Z_]+)\}",
        lambda match: substitution(match[1], substitutions),
        value,
    )


def substitution(key, substitutions):
    try:
        return substitutions[key]
    except KeyError as error:
        raise ValueError(f"unsupported procedure placeholder: {key}") from error
