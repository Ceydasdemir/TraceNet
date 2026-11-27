#!/usr/bin/env bash
# TraceNet isolated test network built from Linux network namespaces.
#
# Runs inside the sandbox VM (or any disposable Linux box).  Nothing here
# touches the host's real interfaces: every interface is a veth pair that
# lives only inside the four namespaces below.
#
#   tn_client            tn_r1                   tn_r2                    tn_server
#  [eth0 10.18.1.2]--[eth0 10.18.1.1  eth1 10.18.2.1]--[eth0 10.18.2.2  eth1 10.18.3.1]--[eth0 10.18.3.2]
#       MTU 1500            MTU 1500                 MTU 1500   MTU $BOTTLENECK_MTU          MTU $BOTTLENECK_MTU
#
#  * 3 IP hops from client to server -> traceroute shows r1, r2, server
#  * r2 -> server link has a smaller MTU (default 1400) -> r2 must answer an
#    oversized DF packet with ICMP Type 3 Code 4, next-hop MTU 1400
#  * the client's default route uses metric 100 like a DHCP lease on a VM,
#    so the proposal's `ip route add blackhole default` works unchanged
#  * the client interface is called eth0, so the proposal's
#    `tc qdisc add dev eth0 ...` commands also work unchanged
#
# Usage:  sudo lab/setup_lab.sh            (BOTTLENECK_MTU=1280 sudo -E ... to change)
#         sudo lab/teardown_lab.sh
set -euo pipefail

BOTTLENECK_MTU="${BOTTLENECK_MTU:-1400}"
NS=(tn_client tn_r1 tn_r2 tn_server)

[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
command -v ip >/dev/null || { echo "iproute2 missing: sudo apt install iproute2" >&2; exit 1; }

for n in "${NS[@]}"; do
    if ip netns list | grep -qw "$n"; then
        echo "lab already exists - run lab/teardown_lab.sh first" >&2; exit 1
    fi
done

for n in "${NS[@]}"; do ip netns add "$n"; ip -n "$n" link set lo up; done

# link <nsA> <ifA> <nsB> <ifB> <mtu>
link() {
    local a=$1 ia=$2 b=$3 ib=$4 mtu=$5 ta="tnv$RANDOM" tb="tnv$RANDOM"
    ip link add "$ta" type veth peer name "$tb"
    ip link set "$ta" netns "$a"; ip link set "$tb" netns "$b"
    ip -n "$a" link set "$ta" name "$ia"; ip -n "$b" link set "$tb" name "$ib"
    ip -n "$a" link set "$ia" mtu "$mtu" up; ip -n "$b" link set "$ib" mtu "$mtu" up
}

link tn_client eth0 tn_r1     eth0 1500
link tn_r1     eth1 tn_r2     eth0 1500
link tn_r2     eth1 tn_server eth0 "$BOTTLENECK_MTU"

ip -n tn_client addr add 10.18.1.2/24 dev eth0
ip -n tn_r1     addr add 10.18.1.1/24 dev eth0
ip -n tn_r1     addr add 10.18.2.1/24 dev eth1
ip -n tn_r2     addr add 10.18.2.2/24 dev eth0
ip -n tn_r2     addr add 10.18.3.1/24 dev eth1
ip -n tn_server addr add 10.18.3.2/24 dev eth0

ip -n tn_client route add default via 10.18.1.1 dev eth0 metric 100
ip -n tn_r1     route add default via 10.18.2.2
ip -n tn_r2     route add 10.18.1.0/24 via 10.18.2.1
ip -n tn_server route add default via 10.18.3.1

for n in tn_r1 tn_r2; do
    ip netns exec "$n" sysctl -qw net.ipv4.ip_forward=1
done
# Linux rate-limits ICMP errors (1/s per peer after a burst of 6).  For
# repeatable measurements the lab turns that off; on the real Internet the
# limit is one reason a traceroute hop can show '*'.
for n in tn_r1 tn_r2 tn_server; do
    ip netns exec "$n" sysctl -qw net.ipv4.icmp_ratelimit=0
done

echo "TraceNet lab is up (bottleneck MTU $BOTTLENECK_MTU on r2 -> server)."
echo "  client  10.18.1.2  (namespace tn_client)"
echo "  r1      10.18.1.1 / 10.18.2.1"
echo "  r2      10.18.2.2 / 10.18.3.1"
echo "  server  10.18.3.2"
echo "Try:  sudo ip netns exec tn_client python3 -m tracenet.probe report 10.18.3.2"
