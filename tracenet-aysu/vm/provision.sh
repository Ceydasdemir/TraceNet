#!/usr/bin/env bash
# Provision the TraceNet sandbox VM (Ubuntu 22.04/24.04).  Also usable by hand
# on any fresh Ubuntu VM (VirtualBox, VMware, Multipass, UTM):  sudo bash provision.sh
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update -q
# python3 runs the probe engine; iproute2 = ip + tc; tcpdump/tshark = captures
apt-get install -yq python3 iproute2 iptables tcpdump tshark

# tc/netem lives in sch_netem, which Ubuntu cloud images ship in linux-modules-extra
apt-get install -yq "linux-modules-extra-$(uname -r)" || echo "!! linux-modules-extra not found for $(uname -r)"
if modprobe sch_netem; then
    echo sch_netem > /etc/modules-load.d/tracenet-netem.conf
    echo "sch_netem loaded"
else
    echo "!! sch_netem could not be loaded - latency/loss tests will fall back or skip"
fi

# Let the vagrant user run tshark/Wireshark captures without sudo
usermod -aG wireshark vagrant 2>/dev/null || true

echo
echo "TraceNet sandbox ready.  Default interface: $(ip -o route show default | awk '{print $5; exit}')"
echo "  cd ~/tracenet-probe && sudo lab/setup_lab.sh && sudo lab/run_test_matrix.sh"
