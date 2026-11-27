#!/usr/bin/env bash
# Run every proposal test case in the namespace lab, recording one .pcap
# (captures/) and one JSON + text result (results/) per scenario.
#
#   sudo lab/setup_lab.sh && sudo lab/run_test_matrix.sh && sudo lab/teardown_lab.sh
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
ip netns list | grep -qw tn_client || { echo "run sudo lab/setup_lab.sh first" >&2; exit 1; }

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p results captures
SERVER=10.18.3.2
PROBE=(python3 -m tracenet.probe)

# run <name> <probe args...>   -> captures/<name>.pcap, results/<name>.json + .txt
run() {
    local name=$1; shift
    echo; echo "################ $name"
    lab/capture.sh "$name" --lab -- "${PROBE[@]}" "$@" --json-out "results/$name.json" \
        | tee "results/$name.txt"
}

lab/faults.sh clear all --lab >/dev/null

run 01_baseline_report        report "$SERVER" -c 10
run 02_ping_baseline          ping   "$SERVER" -c 20
run 03_traceroute_udp         trace  "$SERVER"
run 04_traceroute_icmp        trace  "$SERVER" --icmp
run 05_pmtud_hdrincl_1400     pmtud  "$SERVER"
run 06_pmtud_sockopt_1400     pmtud  "$SERVER" --mode sockopt

lab/faults.sh apply mtu --lab --value 1280
run 07_pmtud_bottleneck_1280  pmtud  "$SERVER"
lab/faults.sh clear mtu --lab

lab/faults.sh apply icmp-filter --lab
run 08_pmtud_icmp_black_hole  pmtud  "$SERVER" -W 0.5
lab/faults.sh clear icmp-filter --lab

lab/faults.sh apply loss --lab
run 09_packet_loss_10pct      ping   "$SERVER" -c 200 -i 0.01 -W 0.5
lab/faults.sh clear loss --lab

if lab/faults.sh apply latency --lab; then
    run 10_latency_150ms_jitter ping "$SERVER" -c 30 -W 2
    lab/faults.sh clear latency --lab
else
    echo "!! 10_latency skipped: netem not available in this kernel" | tee results/10_latency_SKIPPED.txt
fi

lab/faults.sh apply dns-block --lab
run 11_dns_block_icmp_ok      ping   "$SERVER" -c 5
# one UDP datagram to port 53 to show that the DNS path really is blocked
ip netns exec tn_client python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b'x', ('$SERVER', 53)); print('UDP/53 datagram sent (NOT blocked)')
except OSError as e:
    print('UDP/53 datagram blocked by iptables:', e)" | tee -a results/11_dns_block_icmp_ok.txt
ip netns exec tn_client iptables -L OUTPUT -v -n | tee -a results/11_dns_block_icmp_ok.txt
lab/faults.sh clear dns-block --lab

lab/faults.sh apply gateway-blackhole --lab
run 12_gateway_blackhole      report "$SERVER" -c 5 -W 0.5
lab/faults.sh clear gateway-blackhole --lab

echo; echo "################ pcap validation"
python3 tools/pcap_check.py captures/*.pcap | tee results/pcap_check.txt
