#!/bin/bash
# This wrapper is launched with env -i and pinned by the Owner invocation.
set -euo pipefail
umask 077
bundle=$1 manifest_sha=$2 policy_sha=$3 implementation_sha=$4
report=$5
[[ "$report" == /workspaces/CityMind/.local-reports/CityMind_Package_04B_3_I1_R2_Owner_Validation_Compatibility_Exit.md ]]
[[ ! -e "$report" && ! -L "$report" ]]
root=/workspaces/CityMind
python=$root/.venv-multiprovider/bin/python
manifest=$bundle/candidate-final.sha256
policy=$bundle/candidate-policy.json
cd "$root"
verify_file() {
    local actual
    actual=$(/usr/bin/sha256sum -- "$2")
    [[ "${actual%% *}" == "$1" ]]
}
verify_file "$implementation_sha" "$bundle/SHA256SUMS"
verify_file "$manifest_sha" "$manifest"
verify_file "$policy_sha" "$policy"
/usr/bin/sha256sum --quiet --strict -c "$manifest"
# The interpreter and native executables are independently checked before use.
printf '%s\n' \
    '4933b6c4a8521fb3aa93856701e30b3ac2626d3c47ceb22965a3b0b422e85b44  /workspaces/CityMind/.venv-multiprovider/bin/python' \
    'a23c8863860669003dc4660039fe642f5795c8c2195898ebc5d01afa1ac3d11c  /usr/bin/unshare' \
    'bc5945feb8bd26203ebfafea5ce1878bb2e32cb8fb50ab7ae395cfb1e1aaaef1  /bin/bash' \
    'ea200fcc3a7bf723a8e0e2a21ceb3805324812fef36f6ba0552362a9a9e65f92  /usr/sbin/ip' \
    '4c6117ae99adf14e90ee49c860ca6f827db657423d0d0b3e4f6eb29d39daebe0  /usr/bin/readlink' |
    /usr/bin/sha256sum --quiet --strict -c -
parent=$(/usr/bin/readlink /proc/self/ns/net)
state=$(/usr/bin/mktemp -d /tmp/citymind-r2-owner.XXXXXXXX)
/usr/bin/mkdir -m 700 -- "$state/startup"
py=(/usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C "$python" -IBS -X "pycache_prefix=$state/startup")
deadline=$("${py[@]}" -c 'import time; print(time.monotonic() + 1620)')
stop=0
interrupted=0
request_stop() {
    stop=1
    interrupted=1
    if [[ -d "$state" ]]; then
        printf '%s\n' "$1" > "$state/stop-requested"
    fi
}
trap 'request_stop 2' INT
trap 'request_stop 15' TERM
/usr/bin/unshare --user --map-current-user --net \
    /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C "$python" -EB -X "pycache_prefix=$state/startup" \
    "$root/scripts/evidence/validate_r2.py" "$bundle" "$policy" "$policy_sha" \
    --parent-net "$parent" --state "$state" --candidate-sha256 "$manifest_sha" --deadline "$deadline" &
child=$!
while :; do
    stop=0
    status=0
    wait "$child" || status=$?
    # A trapped signal can interrupt wait before the child actually exits.
    if (( ! stop || status < 128 )); then break; fi
done
receipt=UNKNOWN
accounting=null
cleanup=RETAINED
if [[ -f "$state/cleanup-authorized" && ! -L "$state/cleanup-authorized" ]]; then
    {
        IFS= read -r receipt
        IFS= read -r accounting
    } < "$state/cleanup-authorized"
    if /usr/bin/rm -rf -- "$state"; then cleanup=COMPLETE; fi
fi
parent_after=$(/usr/bin/readlink /proc/self/ns/net)
# The Owner shell observed the terminal process exit. This separate local
# report is exclusive and synced. It never writes into the sealed receipt.
"${py[@]}" - "$report" "$receipt" "$status" "$deadline" "$cleanup" "$parent" "$parent_after" "$interrupted" "$accounting" <<'PYREPORT'
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import time

report, receipt, status, deadline, cleanup, parent, parent_after, interrupted, accounting = sys.argv[1:]
status = int(status)
deadline = float(deadline)
intended = "UNKNOWN"
manifest = "UNKNOWN"
if receipt != "UNKNOWN":
    directory = Path(receipt)
    if directory.parent == Path("/workspaces/citymind-reports/evidence") and directory.resolve() == directory:
        try:
            manifest = hashlib.sha256((directory / "SHA256SUMS").read_bytes()).hexdigest()
            intended = json.loads((directory / "terminal-result.json").read_bytes())["intended_exit"]
        except (OSError, ValueError, KeyError):
            intended = "UNKNOWN"
qualification_possible = (status == intended == 0 and manifest != "UNKNOWN"
                          and cleanup == "COMPLETE" and parent == parent_after and interrupted == "0"
                          and accounting != "null")
path = Path(report)
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as stream:
    os.fchmod(stream.fileno(), 0o600)
    if os.fstat(stream.fileno()).st_mode & 0o777 != 0o600:
        raise OSError("validation exit report mode is not private")
    stream.write(
        "# CityMind R2 Owner validation exit\n\n"
        f"- Terminal receipt: {receipt}\n"
        f"- Terminal manifest SHA-256: {manifest}\n"
        f"- Receipt writer intended exit: {intended}\n"
        f"- Owner shell observed terminal process exit: {status}\n"
        f"- Resource accounting after terminal seal: {accounting}\n"
        f"- Private state cleanup: {cleanup}\n"
        f"- Parent namespace preserved: {parent == parent_after}\n"
        f"- Owner wrapper interrupted: {interrupted == '1'}\n"
    )
    stream.flush()
    os.fsync(stream.fileno())
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)
    failures = []
    if min(shutil.disk_usage(directory).free for directory in (
            path.parent, Path("/workspaces/citymind-reports/evidence"), Path("/tmp"))) < 3 * 1024**3:
        failures.append("Disk reserve below 3 GiB after finalization.")
    if time.monotonic() >= deadline:
        failures.append("Aggregate deadline exceeded during finalization.")
    if failures:
        stream.writelines(f"- {message} Execution cannot qualify.\n" for message in failures)
        stream.flush()
        os.fsync(stream.fileno())
    opened = os.fstat(stream.fileno())
    current = path.lstat()
    if (opened.st_mode & 0o777 != 0o600 or opened.st_nlink != 1
            or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)):
        raise OSError("validation exit report was replaced or its mode changed")
raise SystemExit(0 if qualification_possible and not failures else 1)
PYREPORT
