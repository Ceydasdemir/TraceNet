#!/usr/bin/env bash
# Record a .pcap while a command runs (proposal section 5.3).
#
#   sudo lab/capture.sh <name> [--lab] [--dev IF] -- <command ...>
#
# Example (namespace lab):
#   sudo lab/capture.sh pmtud_1400 --lab -- python3 -m tracenet.probe pmtud 10.18.3.2
#
# The trace is written to captures/<name>.pcap and can be opened in Wireshark.
# With --lab, tcpdump and the command both run inside the tn_client namespace.
set -euo pipefail

NAME="${1:?usage: capture.sh <name> [--lab] [--dev IF] -- command...}"; shift
LAB=0; DEV=""
while [[ $# -gt 0 && "$1" != "--" ]]; do
    case "$1" in
        --lab) LAB=1 ;;
        --dev) DEV="$2"; shift ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
    shift
done
[[ "${1:-}" == "--" ]] && shift
[[ $# -gt 0 ]] || { echo "no command given" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
command -v tcpdump >/dev/null || { echo "tcpdump missing: sudo apt install tcpdump" >&2; exit 1; }

if [[ -z "$DEV" ]]; then
    if [[ $LAB -eq 1 ]]; then DEV=eth0
    else DEV=$(ip -o route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
         DEV=${DEV:-any}
    fi
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/captures/$NAME.pcap"
mkdir -p "$ROOT/captures"
PFX=(); [[ $LAB -eq 1 ]] && PFX=(ip netns exec tn_client)

# Only probe traffic: ICMP, UDP (traceroute + DNS); -U = flush every packet
"${PFX[@]}" tcpdump -i "$DEV" -U -s 0 -w "$OUT" 'icmp or udp' 2>/dev/null &
TCPDUMP=$!
sleep 1
set +e
( cd "$ROOT" && "${PFX[@]}" "$@" )
RC=$?
set -e
sleep 1
kill -INT "$TCPDUMP" 2>/dev/null || true
wait "$TCPDUMP" 2>/dev/null || true
echo "[capture] $OUT ($(stat -c %s "$OUT") bytes)"
exit $RC
