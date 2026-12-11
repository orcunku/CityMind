#!/usr/bin/env python3
"""Download an independently pinned list of P04 wheel or Debian archives."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import time
import urllib.parse
import urllib.request

from install_runtime_debian import require
from verify_debian_snapshot import SHA256, pinned_bytes


RESERVE = 3 * 1024**3
TRANSFER_LIMIT = 1024**3
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+%~-]*\.(?:whl|deb)")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("archive redirect requires a new reviewed URL in the pinned plan")


def plan_entries(plan, maximum):
    require(type(maximum) is int and 0 < maximum <= TRANSFER_LIMIT, "invalid transfer ceiling")
    require(plan["schema"] == 1 and isinstance(plan["files"], list) and 0 < len(plan["files"]) <= 256,
            "invalid artifact plan inventory")
    names = set()
    total = 0
    for row in plan["files"]:
        name, url, size, pin = (row[key] for key in ("name", "url", "size", "sha256"))
        require(NAME.fullmatch(name) and name not in names and SHA256.fullmatch(pin)
                and type(size) is int and 0 < size <= maximum, "invalid or duplicate artifact record")
        require(not any(ord(char) <= 32 or ord(char) >= 127 for char in url), "invalid artifact URL bytes")
        parsed = urllib.parse.urlsplit(url)
        expected_host = "files.pythonhosted.org" if name.endswith(".whl") else "snapshot.debian.org"
        basename = urllib.parse.unquote(Path(parsed.path).name)
        remote_name = re.sub(r"_(?:[0-9]+%3a)", "_", name)
        require(parsed.scheme == "https" and parsed.netloc == expected_host
                and not (parsed.fragment or parsed.query) and basename in (name, remote_name),
                "artifact URL is outside its approved origin or file identity")
        total += size
        names.add(name)
    require(total <= maximum, "artifact plan exceeds authorized transfer ceiling")
    return plan["files"], total


def fetch(opener, row, directory):
    url, size, pin = (row[key] for key in ("url", "size", "sha256"))
    filename = row["name"]
    path = directory / filename
    attested = False
    deadline = time.monotonic() + 180
    req = urllib.request.Request(url, headers={"Accept-Encoding": "identity"})
    with opener.open(req, timeout=15) as result:
        require(result.geturl() == url and result.status == 200 and result.headers.get("Content-Length") == str(size)
                and result.headers.get("Content-Encoding", "identity") == "identity",
                f"unexpected archive response: {filename}")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as stream:
            try:
                digest = hashlib.sha256()
                left = size
                while block := result.read1(min(1024**2, left + 1)):
                    require(time.monotonic() <= deadline and len(block) <= left
                            and shutil.disk_usage(directory).free >= RESERVE + len(block),
                            f"archive transfer exceeded bounds: {filename}")
                    left -= len(block)
                    digest.update(block)
                    stream.write(block)
                require(left == 0 and digest.hexdigest() == pin, f"archive size or hash differs: {filename}")
                stream.flush()
                os.fsync(stream.fileno())
                attested = True
            finally:
                if not attested:
                    path.unlink()
    return {"name": filename, "size": size, "sha256": pin}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--max-bytes", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    plan = json.loads(pinned_bytes(args.plan, 2 * 1024**2, args.plan_sha256))
    rows, total = plan_entries(plan, args.max_bytes)
    output = args.output
    parent = output.parent
    info = parent.stat()
    require(output.is_absolute() and output.resolve() == output
            and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "output must be an absent leaf under an owned private directory")
    require(shutil.disk_usage(parent).free >= RESERVE + total, "insufficient transfer storage")
    output.mkdir(mode=0o700)
    if "system.posix_acl_default" in os.listxattr(output):
        os.removexattr(output, "system.posix_acl_default")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    for row in rows:
        print(json.dumps(fetch(opener, row, output), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
