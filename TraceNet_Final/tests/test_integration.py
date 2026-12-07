
import unittest

from integration.collector import (
    convert_dns_report,
    convert_probe_report,
    merge_metrics
)

from diagnostic_engine.engine import generate_diagnostic_report


class TestIntegration(unittest.TestCase):

    def setUp(self):
        # Simulated DNS Engine results
        self.dns_report = [
            {
                "resolver": "8.8.8.8",
                "status": "OK",
                "avg_ms": 21.5
            },
            {
                "resolver": "1.1.1.1",
                "status": "OK",
                "avg_ms": 18.5
            },
            {
                "resolver": "9.9.9.9",
                "status": "TIMEOUT",
                "avg_ms": None
            }
        ]

        # Simulated Probe Engine results
        self.probe_report = {
            "default_route_blackholed": False,
            "gateway_ping": {
                "reachable": True
            },
            "target_ping": {
                "sent": 5,
                "received": 4,
                "reachable": True,
                "loss_pct": 20.0,
                "rtt_avg_ms": 35.5
            },
            "pmtud": {
                "pmtu": 1400
            }
        }

    def test_dns_conversion(self):
        metrics = convert_dns_report(self.dns_report)

        self.assertTrue(metrics["dns_success"])
        self.assertTrue(
            metrics["dns_resolver_results"]["8.8.8.8"]
        )
        self.assertFalse(
            metrics["dns_resolver_results"]["9.9.9.9"]
        )
        self.assertEqual(
            metrics["dns_response_time_ms"], 20.0
        )

    def test_all_dns_resolvers_failed(self):
        dns_report = [
            {
                "resolver": "8.8.8.8",
                "status": "TIMEOUT",
                "avg_ms": None
            },
            {
                "resolver": "1.1.1.1",
                "status": "NETWORK_ERROR",
                "avg_ms": None
            }
        ]

        metrics = convert_dns_report(dns_report)

        self.assertFalse(metrics["dns_success"])
        self.assertIsNone(
            metrics["dns_response_time_ms"]
        )

    def test_empty_dns_report(self):
        with self.assertRaises(ValueError):
            convert_dns_report([])

    def test_probe_conversion(self):
        metrics = convert_probe_report(self.probe_report)

        self.assertTrue(metrics["gateway_reachable"])
        self.assertTrue(metrics["internet_reachable"])
        self.assertEqual(
            metrics["packet_loss_percent"], 20.0
        )
        self.assertEqual(metrics["rtt_ms"], 35.5)
        self.assertEqual(metrics["path_mtu"], 1400)

    def test_gateway_failure(self):
        probe_report = self.probe_report.copy()
        probe_report["default_route_blackholed"] = True

        metrics = convert_probe_report(probe_report)

        self.assertFalse(metrics["gateway_reachable"])

    def test_missing_path_mtu(self):
        """Allow unavailable PMTU on a reachable network."""

        probe_report = self.probe_report.copy()
        probe_report["pmtud"] = None

        metrics = convert_probe_report(probe_report)

        self.assertIsNone(metrics["path_mtu"])
        self.assertTrue(metrics["gateway_reachable"])
        self.assertTrue(metrics["internet_reachable"])

    def test_invalid_path_mtu(self):
        """Reject invalid PMTU measurements."""

        for invalid_mtu in (-100, 0, "1500", True):
            with self.subTest(path_mtu=invalid_mtu):
                probe_report = self.probe_report.copy()
                probe_report["pmtud"] = {
                    "pmtu": invalid_mtu
                }

                with self.assertRaises(ValueError):
                    convert_probe_report(probe_report)

    def test_missing_path_mtu_diagnosis(self):
        """Complete diagnosis even when PMTU is unavailable."""

        probe_report = self.probe_report.copy()
        probe_report["pmtud"] = None

        metrics = merge_metrics(
            convert_probe_report(probe_report),
            convert_dns_report(self.dns_report)
        )

        report = generate_diagnostic_report(metrics)

        self.assertEqual(
            report["status"], "COMPLETED"
        )

        self.assertEqual(
            report["root_cause"], "HIGH_PACKET_LOSS"
        )

        self.assertNotIn(
            "PATH_MTU_CONSTRAINT",
            report["detected_issues"]
        )

        self.assertIn(
            "Path MTU could not be measured. "
            "PMTU probing may be unsupported or filtered.",
            report["warnings"]
        )

    def test_missing_path_mtu_when_gateway_down(self):
        probe_report = self.probe_report.copy()
        probe_report["default_route_blackholed"] = True
        probe_report["pmtud"] = {"pmtu": None}

        metrics = convert_probe_report(probe_report)

        self.assertFalse(metrics["gateway_reachable"])
        self.assertIsNone(metrics["path_mtu"])

    def test_gateway_outage_still_diagnosed(self):
        probe_report = self.probe_report.copy()
        probe_report["default_route_blackholed"] = True

        probe_report["target_ping"] = {
            "sent": 10,
            "received": 0,
            "reachable": False,
            "loss_pct": 100.0,
            "rtt_avg_ms": None
        }

        probe_report["pmtud"] = {"pmtu": None}

        dns_report = [
            {
                "resolver": "8.8.8.8",
                "status": "NETWORK_ERROR",
                "avg_ms": None
            },
            {
                "resolver": "1.1.1.1",
                "status": "NETWORK_ERROR",
                "avg_ms": None
            }
        ]

        metrics = merge_metrics(
            convert_probe_report(probe_report),
            convert_dns_report(dns_report)
        )

        report = generate_diagnostic_report(metrics)

        self.assertEqual(
            report["root_cause"],
            "POSSIBLE_LOCAL_GATEWAY_FAILURE"
        )

        self.assertIn(
            "Path MTU could not be measured because "
            "the path is unreachable.",
            report["warnings"]
        )

    def test_combined_metrics(self):
        dns_metrics = convert_dns_report(
            self.dns_report
        )

        probe_metrics = convert_probe_report(
            self.probe_report
        )

        metrics = merge_metrics(
            probe_metrics,
            dns_metrics
        )

        self.assertTrue(metrics["dns_success"])
        self.assertTrue(metrics["gateway_reachable"])

        self.assertEqual(
            metrics["packet_loss_percent"], 20.0
        )

        self.assertEqual(metrics["path_mtu"], 1400)

    def test_end_to_end_diagnosis(self):
        dns_metrics = convert_dns_report(
            self.dns_report
        )

        probe_metrics = convert_probe_report(
            self.probe_report
        )

        metrics = merge_metrics(
            probe_metrics,
            dns_metrics
        )

        report = generate_diagnostic_report(metrics)

        self.assertEqual(
            report["status"], "COMPLETED"
        )

        self.assertIn(
            "PARTIAL_DNS_FAILURE",
            report["detected_issues"]
        )

        self.assertIn(
            "HIGH_PACKET_LOSS",
            report["detected_issues"]
        )

        self.assertEqual(
            report["root_cause"],
            "HIGH_PACKET_LOSS"
        )

        self.assertEqual(report["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main()
