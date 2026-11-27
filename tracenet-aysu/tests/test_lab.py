"""Integration tests against the namespace lab (root + lab/setup_lab.sh needed).

    sudo lab/setup_lab.sh
    sudo python3 -m unittest tests.test_lab -v

The probes are started through `ip netns exec tn_client` (test harness only;
the probe engine itself never spawns processes).  Skipped automatically when
the lab is not running.
"""

import json
import os
import subprocess
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SERVER, R1, R2 = "10.18.3.2", "10.18.1.1", "10.18.2.2"


def lab_up() -> bool:
    if os.geteuid() != 0:
        return False
    try:
        return "tn_client" in subprocess.run(["ip", "netns", "list"], capture_output=True,
                                             text=True).stdout
    except OSError:
        return False


def probe(*args):
    out = subprocess.run(["ip", "netns", "exec", "tn_client", "python3", "-m", "tracenet.probe",
                          *args, "--json"], cwd=ROOT, capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def fault(action, scenario, *extra):
    subprocess.run([os.path.join(ROOT, "lab", "faults.sh"), action, scenario, "--lab", *extra],
                   check=True, capture_output=True)


@unittest.skipUnless(lab_up(), "namespace lab not running (sudo lab/setup_lab.sh)")
class LabTests(unittest.TestCase):
    def test_ping_server(self):
        r = probe("ping", SERVER, "-c", "5", "-i", "0.05")
        self.assertEqual(r["received"], 5)
        self.assertEqual(r["loss_pct"], 0.0)
        self.assertEqual(r["reply_ttl"], 62)               # 64 - 2 routers

    def test_udp_traceroute_path(self):
        r = probe("trace", SERVER)
        self.assertTrue(r["reached"])
        self.assertEqual([h["responders"] for h in r["hops"]], [[R1], [R2], [SERVER]])
        self.assertEqual(r["hops"][-1]["probes"][0]["icmp"], "port-unreachable")

    def test_icmp_traceroute_path(self):
        r = probe("trace", SERVER, "--icmp")
        self.assertTrue(r["reached"])
        self.assertEqual(r["hop_count"], 3)

    def test_pmtud_both_modes(self):
        for mode in ("hdrincl", "sockopt"):
            r = probe("pmtud", SERVER, "--mode", mode)
            self.assertEqual(r["pmtu"], 1400, mode)
            self.assertEqual(r["method"], "icmp-frag-needed")
            self.assertEqual(r["bottleneck_router"], R2)
            self.assertEqual(r["steps"][0]["next_hop_mtu"], 1400)

    def test_pmtud_lower_bottleneck(self):
        fault("apply", "mtu", "--value", "1280")
        try:
            self.assertEqual(probe("pmtud", SERVER)["pmtu"], 1280)
        finally:
            fault("clear", "mtu")

    def test_pmtud_black_hole(self):
        fault("apply", "icmp-filter")
        try:
            r = probe("pmtud", SERVER, "-W", "0.3")
        finally:
            fault("clear", "icmp-filter")
        self.assertEqual(r["pmtu"], 1400)
        self.assertTrue(r["icmp_black_hole_suspected"])
        self.assertEqual(r["method"], "probe-search")

    def test_packet_loss_measured(self):
        fault("apply", "loss")
        try:
            r = probe("ping", SERVER, "-c", "200", "-i", "0.005", "-W", "0.3")
        finally:
            fault("clear", "loss")
        self.assertTrue(3.0 <= r["loss_pct"] <= 20.0, r["loss_pct"])   # 10% +/- sampling noise

    def test_dns_block_leaves_icmp_working(self):
        fault("apply", "dns-block")
        try:
            r = probe("ping", SERVER, "-c", "3", "-i", "0.05")
        finally:
            fault("clear", "dns-block")
        self.assertEqual(r["loss_pct"], 0.0)

    def test_gateway_blackhole(self):
        fault("apply", "gateway-blackhole")
        try:
            r = probe("report", SERVER, "-c", "3", "-W", "0.3")
        finally:
            fault("clear", "gateway-blackhole")
        self.assertTrue(r["default_route_blackholed"])
        self.assertEqual(r["target_ping"]["loss_pct"], 100.0)
        self.assertIn("EINVAL", r["target_ping"]["send_errors"])
        self.assertFalse(r["traceroute"]["reached"])

    def test_full_report_metrics(self):
        r = probe("report", SERVER, "-c", "5")
        self.assertEqual(r["gateway"], R1)
        self.assertEqual(r["gateway_ping"]["loss_pct"], 0.0)
        self.assertEqual(r["tndp_metrics"]["0x12"], 1400)
        self.assertEqual(r["tndp_metrics"]["0x11"], 0)


if __name__ == "__main__":
    unittest.main()
