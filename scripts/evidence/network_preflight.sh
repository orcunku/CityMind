#!/bin/bash
set -Eeuo pipefail

mode=$1
python=$2
host_namespace=$3
log=$4
shift 4
exec 3>&1 4>&2 > "$log" 2>&1
phase=mode
trap 'printf "preflight rejected: %s (status %s)\n" "$phase" "$?"' ERR
[[ "$mode" == loopback || "$mode" == offline ]]
phase=namespace
namespace=$(/usr/bin/readlink /proc/self/ns/net)
[[ "$namespace" != "$host_namespace" ]]
printf 'namespace=%s parent_namespace=%s mode=%s\n' "$namespace" "$host_namespace" "$mode"

ip=/usr/sbin/ip
phase=interfaces
links=$("$ip" -o link show)
printf '%s\n' "$links"
if [[ -n "$links" ]]; then
    [[ "$links" =~ ^[0-9]+:\ lo:\  && "$links" != *$'\n'* ]]
fi
if [[ "$mode" == loopback ]]; then
    [[ -n "$links" ]]
    "$ip" link set lo up
elif [[ -n "$links" ]]; then
    "$ip" link set lo down
fi
printf "interfaces after transition:\n"
"$ip" -o link show
phase=routes
for family in -4 -6; do
    routes=$("$ip" "$family" route show table all)
    if [[ "$family" == -4 ]]; then label=IPv4; else label=IPv6; fi
    printf '%s routes:\n%s\n' "$label" "$routes"
    [[ ! "$routes" =~ (^|[[:space:]])default([[:space:]]|$) ]]
    if [[ "$mode" == offline ]]; then
        [[ -z "$routes" ]]
    fi
done

phase=socket-probe
cache_parent=${TMPDIR:?disposable TMPDIR is required}
cache=$(/usr/bin/mktemp -d -- "$cache_parent/net-cache.XXXXXXXX")
trap '/usr/bin/rmdir -- "$cache"' EXIT
"$python" -IB -X "pycache_prefix=$cache" - "$mode" <<'PY'
import errno
import socket
import sys

with socket.socket() as sock:
    sock.settimeout(2)
    result = sock.connect_ex(("192.0.2.1", 443))
    if result not in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        raise SystemExit(f"unexpected off-loopback connect result: {result}")
    print(f"off-loopback connect blocked, errno={result}")

if sys.argv[1] == "loopback":
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        with socket.socket(family) as server, socket.socket(family) as client:
            server.settimeout(2)
            client.settimeout(2)
            server.bind((address, 0))
            server.listen()
            client.connect(server.getsockname())
            peer, _ = server.accept()
            peer.close()
            print(f"loopback connect verified: {address}")
PY

/usr/bin/rmdir -- "$cache"
trap - EXIT
printf "preflight=PASS\n"
trap - ERR
exec 1>&3 2>&4 3>&- 4>&-
if (( $# )); then
    exec "$@"
fi
