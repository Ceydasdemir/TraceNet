#!/usr/bin/env bash
# =====================================================================
# TraceNet - Controlled Fault Injection (Group 18, Probe Engine part)
#
# Run ONLY inside the isolated Linux test VM, from the TraceNet folder:
#
#     sudo bash fault_tests.sh            # all scenarios
#     sudo bash fault_tests.sh mtu loss   # only the named scenarios
#
# Scenarios: baseline delay loss dns_block gateway mtu mtu_blackhole
#
# For every scenario the script:
#   1. saves the network state (tc / routes / iptables) BEFORE,
#   2. applies the fault (tc/netem, iptables, blackhole route, netns),
#   3. records a .pcap with tcpdump while main_linux.py runs,
#   4. removes the fault and saves the network state AFTER,
# so the captures folder proves that the VM was restored every time.
# The cleanup also runs on Ctrl+C or on any error (trap).
# =====================================================================

set -u

ALL_CASES="baseline delay loss dns_block gateway mtu mtu_blackhole"
MTU_LIMIT=1400                    # bottleneck MTU for the netns scenarios
NS_TARGET=10.99.2.2               # "server" inside the test topology
IPT_TAG="tracenet-test"

# ---------------------------------------------------------------- checks
if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo:  sudo bash fault_tests.sh"; exit 1
fi

cd "$(dirname "$0")" || exit 1
if [ ! -f main_linux.py ]; then
    echo "main_linux.py not found - run this from the TraceNet folder."; exit 1
fi

VIRT=$(systemd-detect-virt 2>/dev/null || echo none)
if [ "$VIRT" = "none" ] && [ "${TN_FORCE:-0}" != "1" ]; then
    echo "This does not look like a virtual machine (systemd-detect-virt=none)."
    echo "Fault injection is only allowed inside the isolated test VM. Aborting."
    exit 1
fi

IF="${TN_IF:-$(ip route show default | awk '$1=="default" && $2=="via" {print $5; exit}')}"
if [ -z "$IF" ] || ! ip link show "$IF" >/dev/null 2>&1; then
    echo "Could not find the uplink interface (set TN_IF=enp0s1)."; exit 1
fi

for tool in tc ip iptables tcpdump python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Missing tool: $tool"; exit 1; }
done

RUN_USER="${SUDO_USER:-root}"
USER_HOME=$(getent passwd "$RUN_USER" | cut -d: -f6)
OUT="${TN_OUT:-$USER_HOME/captures/fault_$(date +%Y%m%d_%H%M%S)}"
mkdir -p "$OUT"

CASES="${*:-$ALL_CASES}"
for c in $CASES; do
    case " $ALL_CASES " in *" $c "*) ;; *) echo "Unknown scenario: $c"; exit 1;; esac
done

echo "VM: $VIRT | uplink: $IF | output: $OUT"
echo "Scenarios: $CASES"

# Original root qdisc of the uplink (e.g. pfifo_fast or fq_codel), so that
# deleting the netem qdisc does not leave the kernel default in its place.
ORIG_QDISC=$(tc qdisc show dev "$IF" | awk '$0 ~ / root / {print $2; exit}')

# --------------------------------------------------------------- cleanup
TCPDUMP_PID=""

remove_faults() {
    if tc qdisc show dev "$IF" | grep -q netem; then
        tc qdisc del dev "$IF" root 2>/dev/null
    fi
    if [ -n "$ORIG_QDISC" ] && [ "$ORIG_QDISC" != "noqueue" ] && \
       ! tc qdisc show dev "$IF" | grep -q "qdisc $ORIG_QDISC .* root"; then
        tc qdisc replace dev "$IF" root "$ORIG_QDISC" 2>/dev/null
    fi
    while iptables -D OUTPUT -p udp --dport 53 -m comment --comment "$IPT_TAG" -j DROP 2>/dev/null; do :; done
    while ip route del blackhole default metric 0 2>/dev/null; do :; done
    ip route del 10.99.2.0/24 2>/dev/null
    ip netns del tn_s 2>/dev/null
    ip netns del tn_r 2>/dev/null
    ip link del tn-h 2>/dev/null
    return 0
}

stop_capture() {
    if [ -n "$TCPDUMP_PID" ]; then
        sleep 1
        kill "$TCPDUMP_PID" 2>/dev/null
        wait "$TCPDUMP_PID" 2>/dev/null
        TCPDUMP_PID=""
    fi
}

cleanup() {
    stop_capture
    remove_faults
    chown -R "$RUN_USER": "$OUT" 2>/dev/null
}
trap cleanup EXIT
trap 'echo; echo "Interrupted - restoring network..."; exit 130' INT TERM

save_state() {   # $1 = file
    {
        # qdisc handles (e.g. "0:" vs "8004:") change on every re-creation,
        # so they are removed before comparing; the qdisc type must match.
        echo "### tc qdisc ($IF)"; tc qdisc show dev "$IF" | sed -E 's/^(qdisc [a-z_]+) [0-9a-f]+: /\1 /'

        echo "### ip route";       ip route show
        echo "### iptables OUTPUT"; iptables -S OUTPUT
        echo "### netns";           ip netns list
    } > "$1" 2>&1
}

# ------------------------------------------------------- test topology
# VM (tn-h 10.99.1.1) --1500-- tn_r router --MTU 1400-- tn_s (10.99.2.2)
build_mtu_topology() {
    ip netns add tn_r
    ip netns add tn_s
    ip link add tn-h type veth peer name tn-r0
    ip link add tn-r1 type veth peer name tn-s0
    ip link set tn-r0 netns tn_r
    ip link set tn-r1 netns tn_r
    ip link set tn-s0 netns tn_s

    ip addr add 10.99.1.1/24 dev tn-h
    ip link set tn-h up

    ip -n tn_r addr add 10.99.1.2/24 dev tn-r0
    ip -n tn_r addr add 10.99.2.1/24 dev tn-r1
    ip -n tn_r link set lo up
    ip -n tn_r link set tn-r0 up
    ip -n tn_r link set tn-r1 mtu "$MTU_LIMIT" up
    ip netns exec tn_r sysctl -qw net.ipv4.ip_forward=1

    ip -n tn_s addr add "$NS_TARGET"/24 dev tn-s0
    ip -n tn_s link set lo up
    ip -n tn_s link set tn-s0 mtu "$MTU_LIMIT" up
    ip -n tn_s route add default via 10.99.2.1

    ip route add 10.99.2.0/24 via 10.99.1.2
}

# -------------------------------------------------------------- runner
run_case() {   # $1 = scenario name
    local name="$1" target="8.8.8.8" n="$2"
    local base
    base="$OUT/$(printf '%02d' "$n")_${name}"

    echo
    echo "=================================================================="
    echo " Scenario $n: $name"
    echo "=================================================================="

    save_state "${base}_state_before.txt"

    case "$name" in
        baseline)  ;;
        delay)     tc qdisc add dev "$IF" root netem delay 150ms 30ms ;;
        loss)      tc qdisc add dev "$IF" root netem loss 10% ;;
        dns_block) iptables -I OUTPUT -p udp --dport 53 -m comment --comment "$IPT_TAG" -j DROP ;;
        gateway)   ip route add blackhole default metric 0 ;;
        mtu)       build_mtu_topology; target="$NS_TARGET" ;;
        mtu_blackhole)
                   build_mtu_topology; target="$NS_TARGET"
                   # router silently drops ICMP Fragmentation Needed -> PMTUD black hole
                   ip netns exec tn_r iptables -A OUTPUT -p icmp --icmp-type fragmentation-needed -j DROP ;;
    esac
    save_state "${base}_state_during.txt"

    tcpdump -i any -nn -U -Z root -w "${base}.pcap" 'icmp or udp' >/dev/null 2>"${base}_tcpdump.log" &
    TCPDUMP_PID=$!
    sleep 2

    timeout 300 python3 -u main_linux.py "$target" 2>&1 | tee "${base}_output.txt"

    if [ "$name" = "delay" ] || [ "$name" = "loss" ]; then
        # 10 pings are too few to measure a 10% loss reliably, so a longer
        # standalone run verifies the RTT / loss calculation itself.
        echo
        echo "--- Standalone raw ICMP ping, 50 probes ---"
        python3 -m tracenet.probe ping 8.8.8.8 -c 50 2>&1 | tail -n 3 | tee -a "${base}_output.txt"
    fi

    if [ "$target" = "$NS_TARGET" ]; then
        echo
        echo "--- Standalone PMTUD (hdrincl and sockopt modes) and traceroute ---"
        {
            python3 -m tracenet.probe pmtud "$target"
            python3 -m tracenet.probe pmtud "$target" --mode sockopt
            python3 -m tracenet.probe trace "$target"
        } 2>&1 | tee -a "${base}_output.txt"
    fi

    stop_capture
    remove_faults
    save_state "${base}_state_after.txt"

    if ! diff -q "${base}_state_before.txt" "${base}_state_after.txt" >/dev/null; then
        echo "WARNING: network state after '$name' differs from before - see ${base}_state_*.txt"
    else
        echo "Network restored (state_before == state_after)."
    fi

    {
        printf '%-14s ' "$name"
        grep -m1 '^Root Cause:' "${base}_output.txt" || echo "Root Cause: (no diagnosis - see output)"
    } >> "$OUT/summary.txt"
}

i=0
for c in $CASES; do
    run_case "$c" "$i"
    i=$((i + 1))
done

echo
echo "=================== SUMMARY ==================="
cat "$OUT/summary.txt"
echo "Files saved in: $OUT"
