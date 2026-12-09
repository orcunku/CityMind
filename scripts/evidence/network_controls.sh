#!/bin/bash
set -eu
control=$1 helper=$2 python=$3 parent=$4 log=$5 marker=$6
ip=/usr/sbin/ip
ns=$(/usr/bin/readlink /proc/self/ns/net)
if [[ "$ns" == "$parent" ]]; then
    echo "ISOLATION_TRANSITION_FAILED: namespace matches caller" >&2
    exit 98
fi
state() {
    echo "interfaces:"
    "$ip" -o link show || return
    echo "IPv4 routes:"
    "$ip" -4 route show table all || return
    echo "IPv6 routes:"
    "$ip" -6 route show table all
}
mode=offline
payload=(/usr/bin/touch "$marker")
case "$control" in
    N1) mode=loopback ;;
    N2) parent=$ns ;;
    N3|N3b)
        if [[ "$control" == N3 ]]; then mode=loopback; fi
        "$ip" link set lo up && "$ip" -4 route add default dev lo &&
            "$ip" -6 route add default dev lo || exit 90
        ;;
    N4) "$ip" link add i1r1dummy type dummy || exit 90 ;;
    N5) mode=bogus ;;
    N6) payload=(/nonexistent/citymind-evidence-payload) ;;
    *) exit 99 ;;
esac
echo "SETUP_OK $control"
echo "before"
state || exit 90
rc=0
TMPDIR=${marker%/*} /bin/bash "$helper" "$mode" "$python" "$parent" "$log" "${payload[@]}" || rc=$?
echo "after"
state || exit 90
exit "$rc"
