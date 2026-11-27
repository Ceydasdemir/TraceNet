#!/usr/bin/env bash
# Remove the TraceNet namespace lab (deleting a namespace deletes its veths).
set -u
[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
for n in tn_client tn_r1 tn_r2 tn_server; do
    ip netns del "$n" 2>/dev/null && echo "removed $n"
done
exit 0
