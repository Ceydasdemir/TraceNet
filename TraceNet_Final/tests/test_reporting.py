
import unittest

from diagnostic_engine.engine import generate_diagnostic_report


class TestDiagnosticReporting(unittest.TestCase):

    def setUp(self):
        self.metrics = {
            "gateway_reachable": True,
            "internet_reachable": True,
            "dns_success": True,
            "dns_response_time_ms": 20.0,
            "packet_loss_percent": 0.0,
            "path_mtu": 1500,
            "expected_mtu": 1500
        }

    def test_normal_network_report(self):
        report = generate_diagnostic_report(self.metrics)

        self.assertEqual(report["status"], "COMPLETED")
        self.assertEqual(report["root_cause"], "NO_ISSUE_DETECTED")
        self.assertEqual(report["severity"], "LOW")

    def test_gateway_failure_report(self):
        self.metrics["gateway_reachable"] = False

        report = generate_diagnostic_report(self.metrics)

        self.assertEqual(
            report["root_cause"],
            "POSSIBLE_LOCAL_GATEWAY_FAILURE"
        )
        self.assertEqual(report["severity"], "HIGH")

    def test_dns_failure_report(self):
        self.metrics["dns_success"] = False
        self.metrics["dns_response_time_ms"] = None

        report = generate_diagnostic_report(self.metrics)

        self.assertEqual(
            report["root_cause"],
            "POSSIBLE_DNS_FAILURE"
        )
        self.assertEqual(report["severity"], "MEDIUM")

    def test_missing_internet_measurement_warning(self):
        del self.metrics["internet_reachable"]

        report = generate_diagnostic_report(self.metrics)

        self.assertIn(
            "Internet reachability was not measured.",
            report["warnings"]
        )

    def test_high_latency_report(self):
        self.metrics["rtt_ms"] = 180.0

        report = generate_diagnostic_report(self.metrics)

        self.assertEqual(report["detected_issues"], ["HIGH_LATENCY"])
        self.assertEqual(report["root_cause"], "HIGH_NETWORK_LATENCY")
        self.assertEqual(report["severity"], "MEDIUM")
