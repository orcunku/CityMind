#!/bin/bash
set -eu
control=$1 helper=$2 python=$3 parent=$4 log=$5 marker=$6
ip=/usr/sbin/ip
ns=$(/usr/bin/readlink /proc/self/ns/net)
[[ "$ns" != "$parent" ]] || exit 98
state() {
    "$ip" -o link show && "$ip" -4 route show table all && "$ip" -6 route show table all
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
/bin/bash "$helper" "$mode" "$python" "$parent" "$log" "${payload[@]}" || rc=$?
echo "after"
state || exit 90
exit "$rc"
