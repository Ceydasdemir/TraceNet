#!/usr/bin/env bash
# TraceNet fault injection (proposal section 5.2).
#
#   sudo lab/faults.sh apply  <scenario> [--lab] [--dev IF] [--value V]
#   sudo lab/faults.sh clear  <scenario> [--lab] [--dev IF]
#   sudo lab/faults.sh clear  all        [--lab]
#   sudo lab/faults.sh status            [--lab]
#
# Scenarios (commands are the ones listed in the proposal):
#   latency            tc qdisc add dev eth0 root netem delay 150ms 30ms
#   loss               tc qdisc add dev eth0 root netem loss 10%
#   dns-block          iptables -A OUTPUT -p udp --dport 53 -j DROP
#   gateway-blackhole  ip route add blackhole default
#   icmp-filter        drop ICMP Type 3 Code 4 -> PMTUD "black hole"
#   mtu                lower the bottleneck MTU (default 1280)
#
# Without --lab the commands run directly in the sandbox VM on --dev
# (default: the interface of the default route, e.g. eth0 or enp0s3).  With --lab they run inside the namespace lab created by
# lab/setup_lab.sh (client namespace tn_client, whose interface is also eth0).
#
# SAFETY: only run this inside the isolated sandbox VM - never on a machine
# whose network you need.
set -euo pipefail

ACTION="${1:-}"; [[ $# -gt 0 ]] && shift
SCENARIO=""
if [[ $# -gt 0 && "$1" != --* ]]; then SCENARIO="$1"; shift; fi
LAB=0; DEV=""; VALUE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --lab) LAB=1 ;;
        --dev) DEV="$2"; shift ;;
        --value) VALUE="$2"; shift ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
    shift
done

[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }

# Interface: eth0 inside the lab; in the VM the interface of the default
# route (Ubuntu on VirtualBox calls it enp0s3, not eth0).
if [[ -z "$DEV" ]]; then
    if [[ $LAB -eq 1 ]]; then DEV=eth0
    else DEV=$(ip -o route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
         DEV=${DEV:-eth0}
    fi
fi

# in_ns <namespace> cmd...   (namespace ignored outside --lab)
in_ns() { local ns=$1; shift; if [[ $LAB -eq 1 ]]; then ip netns exec "$ns" "$@"; else "$@"; fi; }
client() { in_ns tn_client "$@"; }
say() { echo "[faults] $*"; }

if [[ $LAB -eq 1 ]] && ! ip netns list | grep -qw tn_client; then
    echo "namespace lab not found - run sudo lab/setup_lab.sh first" >&2; exit 1
fi

netem() {           # netem <args...>  (replace = idempotent)
    if ! client tc qdisc replace dev "$DEV" root netem "$@" 2>/tmp/tracenet_netem.err; then
        if grep -qi "unknown" /tmp/tracenet_netem.err; then
            echo "netem is not available in this kernel." >&2
            echo "On Ubuntu: sudo apt install linux-modules-extra-\$(uname -r) && sudo modprobe sch_netem" >&2
        else
            cat /tmp/tracenet_netem.err >&2
        fi
        return 1
    fi
}

LOSS_RULE=(OUTPUT -o "$DEV" -m statistic --mode random --probability 0.10 -m comment --comment tracenet-loss -j DROP)
DNS_RULE=(OUTPUT -p udp --dport 53 -m comment --comment tracenet-dns -j DROP)
FRAG_RULE=(-p icmp --icmp-type fragmentation-needed -m comment --comment tracenet-icmp-filter -j DROP)

apply() {
    case "$SCENARIO" in
        latency)
            netem delay 150ms 30ms
            say "netem delay 150ms +/- 30ms on $DEV" ;;
        loss)
            if netem loss 10% 2>/dev/null; then
                say "netem loss 10% on $DEV"
            else
                # Fallback for kernels without sch_netem: same effect, random 10% drop
                client iptables -A "${LOSS_RULE[@]}"
                say "netem unavailable -> iptables statistic 10% random drop on $DEV"
            fi ;;
        dns-block)
            client iptables -A "${DNS_RULE[@]}"
            say "UDP/53 dropped (ICMP untouched)" ;;
        gateway-blackhole)
            if ! client ip route add blackhole default 2>/dev/null; then
                # an existing metric-0 default route: save it, then replace it
                client ip route show default > /tmp/tracenet_default_route.bak
                client ip route replace blackhole default
                say "saved original default route to /tmp/tracenet_default_route.bak"
            fi
            say "blackhole default route installed" ;;
        icmp-filter)
            if [[ $LAB -eq 1 ]]; then
                ip netns exec tn_r2 iptables -A OUTPUT "${FRAG_RULE[@]}"
                say "r2 no longer sends ICMP Fragmentation Needed (PMTUD black hole)"
            else
                iptables -A INPUT "${FRAG_RULE[@]}"
                say "incoming ICMP Fragmentation Needed dropped (PMTUD black hole)"
            fi ;;
        mtu)
            local mtu="${VALUE:-1280}"
            if [[ $LAB -eq 1 ]]; then
                ip -n tn_r2 link set eth1 mtu "$mtu"; ip -n tn_server link set eth0 mtu "$mtu"
                say "bottleneck link r2 -> server MTU set to $mtu"
            else
                ip link set "$DEV" mtu "$mtu"; say "$DEV MTU set to $mtu"
            fi ;;
        *) usage ;;
    esac
}

del_rule() { while in_ns "$1" iptables -D "${@:2}" 2>/dev/null; do :; done; }

clear_one() {
    case "$1" in
        latency|loss)
            client tc qdisc del dev "$DEV" root 2>/dev/null || true
            del_rule tn_client "${LOSS_RULE[@]}" ;;
        dns-block)
            del_rule tn_client "${DNS_RULE[@]}" ;;
        gateway-blackhole)
            while client ip route del blackhole default 2>/dev/null; do :; done
            if [[ -s /tmp/tracenet_default_route.bak ]]; then
                while read -r line; do client ip route replace $line; done < /tmp/tracenet_default_route.bak
                rm -f /tmp/tracenet_default_route.bak
                say "original default route restored"
            fi ;;
        icmp-filter)
            if [[ $LAB -eq 1 ]]; then del_rule tn_r2 OUTPUT "${FRAG_RULE[@]}"
            else del_rule tn_client INPUT "${FRAG_RULE[@]}"; fi ;;
        mtu)
            if [[ $LAB -eq 1 ]]; then
                local mtu="${VALUE:-1400}"
                ip -n tn_r2 link set eth1 mtu "$mtu"; ip -n tn_server link set eth0 mtu "$mtu"
            else
                ip link set "$DEV" mtu "${VALUE:-1500}"
            fi ;;
        *) usage ;;
    esac
    say "cleared $1"
}

status() {
    echo "--- qdisc ($DEV)";    client tc qdisc show dev "$DEV" || true
    echo "--- default routes"; client ip route show default || true
    echo "--- iptables";       client iptables -S | grep tracenet || echo "(no tracenet rules)"
    if [[ $LAB -eq 1 ]]; then
        echo "--- r2 iptables"; ip netns exec tn_r2 iptables -S | grep tracenet || echo "(none)"
        echo "--- bottleneck MTU"; ip -n tn_r2 -o link show eth1 | grep -o 'mtu [0-9]*'
    fi
}

usage() { sed -n '2,20p' "$0"; exit 2; }

case "$ACTION" in
    apply)  [[ -n "$SCENARIO" ]] || usage; apply ;;
    clear)  [[ -n "$SCENARIO" ]] || usage
            if [[ "$SCENARIO" == all ]]; then
                for s in latency dns-block gateway-blackhole icmp-filter; do clear_one "$s"; done
            else clear_one "$SCENARIO"; fi ;;
    status) status ;;
    *) usage ;;
esac
