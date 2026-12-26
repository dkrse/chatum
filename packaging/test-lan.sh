#!/bin/sh
# Tests that computers find each other in every network and not only in the one with the default
# route, as with a VPN. Two computers are simulated in a sandbox without the real network.
# Needs unshare, nsenter and ip.
#   packaging/test-lan.sh [directory with programs, by default target/debug]
set -eu
if [ "${1:-}" != inside ]; then
    bin=$(cd "${1:-$(dirname "$0")/../target/debug}" && pwd)
    exec timeout 60 unshare -rnm --pid --fork --kill-child sh "$0" inside "$bin"
fi
bin=$2
t=$(mktemp -d)
trap 'rm -r "$t"' EXIT
mount -t proc proc /proc
unshare -n sleep 60 &
other=$!
sleep 0.5
there() { nsenter -t $other -n "$@"; }

ip link set lo up
ip link add lan type veth peer name lan netns $other
ip addr add 192.168.77.1/24 dev lan
ip link set lan up
# Stands for a VPN that takes over the default route.
ip link add vpn type dummy
ip addr add 10.99.0.1/24 dev vpn
ip link set vpn up
ip route add default dev vpn
there ip link set lo up
there ip addr add 192.168.77.2/24 dev lan
there ip link set lan up

for n in a b; do
    mkdir "$t/$n"
    echo '{"notifications":false}' > "$t/$n/config.json"
done
a() { CHATUM_HOME=$t/a "$bin/chatum" "$@"; }
b() { CHATUM_HOME=$t/b "$bin/chatum" "$@"; }
CHATUM_HOME=$t/a "$bin/chatumd" 2> "$t/a/log" &
CHATUM_HOME=$t/b there "$bin/chatumd" 2> "$t/b/log" &
sleep 1
a add b "$(b id)" > /dev/null
b add a "$(a id)" > /dev/null
n=0
until a list | grep -q ' online'; do
    n=$((n + 1))
    [ $n -lt 20 ] || { echo "FAILED: they do not find each other"; cat "$t"/*/log; exit 1; }
    sleep 1
done
echo "ok: found after $n s"
