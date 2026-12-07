
import unittest

from diagnostic_engine.rules import (
    check_gateway,
    check_dns,
    check_packet_loss,
    check_path_mtu,
    check_high_latency
)

from diagnostic_engine.engine import (
    diagnose_network,
    identify_root_cause,
    validate_metrics
)


class TestDiagnostics(unittest.TestCase):

    def test_gateway_failure(self):
        metrics = {"gateway_reachable": False}

        result = check_gateway(metrics)

        self.assertEqual(result, "GATEWAY_UNREACHABLE")

    def test_dns_failure(self):
        metrics = {"dns_success": False}

        result = check_dns(metrics)

        self.assertEqual(result, "DNS_FAILURE")

    def test_high_packet_loss(self):
        metrics = {"packet_loss_percent": 10.0}

        result = check_packet_loss(metrics)

        self.assertEqual(result, "HIGH_PACKET_LOSS")

    def test_path_mtu_constraint(self):
        metrics = {"path_mtu": 1400}

        result = check_path_mtu(metrics)

        self.assertEqual(result, "PATH_MTU_CONSTRAINT")

    def test_normal_network(self):
        metrics = {
            "gateway_reachable": True,
            "dns_success": True,
            "packet_loss_percent": 0.0,
            "path_mtu": 1500
        }

        result = diagnose_network(metrics)

        self.assertEqual(result, ["NO_ISSUE_DETECTED"])

    def test_root_cause_dns_failure(self):
        metrics = {
            "gateway_reachable": True,
            "dns_success": False,
            "packet_loss_percent": 0.0,
            "path_mtu": 1500
        }

        result = identify_root_cause(metrics)

        self.assertEqual(result, "POSSIBLE_DNS_FAILURE")

    def test_invalid_packet_loss(self):
        metrics = {
            "gateway_reachable": True,
            "dns_success": True,
            "packet_loss_percent": 150.0,
            "path_mtu": 1500
        }

        with self.assertRaises(ValueError):
            validate_metrics(metrics)

    def test_internet_connectivity_failure(self):
        metrics = {
            "gateway_reachable": True,
            "internet_reachable": False,
            "dns_success": False,
            "packet_loss_percent": 0.0,
            "path_mtu": 1500
        }

        result = identify_root_cause(metrics)

        self.assertEqual(
            result,
            "POSSIBLE_INTERNET_CONNECTIVITY_FAILURE"
        )

    def test_all_dns_resolvers_failed(self):
        metrics = {
            "gateway_reachable": True,
            "internet_reachable": True,
            "dns_success": False,
            "packet_loss_percent": 0.0,
            "path_mtu": 1500,
            "dns_resolver_results": {
                "8.8.8.8": False,
                "1.1.1.1": False
            }
        }

        result = identify_root_cause(metrics)

        self.assertEqual(
            result,
            "POSSIBLE_DNS_CONNECTIVITY_FAILURE"
        )

    def test_partial_dns_failure(self):
        metrics = {
            "gateway_reachable": True,
            "internet_reachable": True,
            "dns_success": False,
            "packet_loss_percent": 0.0,
            "path_mtu": 1500,
            "dns_resolver_results": {
                "8.8.8.8": False,
                "1.1.1.1": True
            }
        }

        result = identify_root_cause(metrics)

        self.assertEqual(
            result,
            "POSSIBLE_DNS_RESOLVER_FAILURE"
        )

    def test_custom_expected_mtu(self):
        metrics = {
            "gateway_reachable": True,
            "internet_reachable": True,
            "dns_success": True,
            "packet_loss_percent": 0.0,
            "path_mtu": 1400,
            "expected_mtu": 1400
        }

        result = identify_root_cause(metrics)

        self.assertEqual(result, "NO_ISSUE_DETECTED")

    def test_high_latency_rule(self):
        self.assertEqual(
            check_high_latency({"rtt_ms": 150.0}),
            "HIGH_LATENCY"
        )
        self.assertIsNone(check_high_latency({"rtt_ms": 40.0}))
        self.assertIsNone(check_high_latency({"rtt_ms": None}))

    def test_root_cause_high_network_latency(self):
        metrics = {
            "gateway_reachable": True,
            "internet_reachable": True,
            "dns_success": True,
            "packet_loss_percent": 0.0,
            "path_mtu": 1500,
            "rtt_ms": 165.0
        }

        self.assertEqual(diagnose_network(metrics), ["HIGH_LATENCY"])
        self.assertEqual(
            identify_root_cause(metrics),
            "HIGH_NETWORK_LATENCY"
        )
