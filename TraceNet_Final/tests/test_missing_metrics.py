
import unittest

from protocol.tndp import (
    encode_tlv_metrics,
    decode_tlv_metrics,
    create_message,
    parse_message,
    RESP_METRIC_REPORT
)

from diagnostic_engine.engine import (
    generate_diagnostic_report
)


class TestMissingMetrics(unittest.TestCase):

    def test_unavailable_pmtu_encoding(self):
        """Encode unavailable PMTU as a zero-length TLV."""

        metrics = {"path_mtu": None}

        payload = encode_tlv_metrics(metrics)

        self.assertEqual(
            payload,
            bytes.fromhex("12 00")
        )

    def test_unavailable_pmtu_decoding(self):
        """Decode a zero-length PMTU TLV as None."""

        payload = bytes.fromhex("12 00")

        metrics = decode_tlv_metrics(payload)

        self.assertIn("path_mtu", metrics)
        self.assertIsNone(metrics["path_mtu"])

    def test_missing_pmtu_field(self):
        """Distinguish absent PMTU from unavailable PMTU."""

        payload = encode_tlv_metrics({})
        metrics = decode_tlv_metrics(payload)

        self.assertNotIn("path_mtu", metrics)

    def test_valid_pmtu_encoding(self):
        """Preserve the standard PMTU representation."""

        metrics = {"path_mtu": 1500}

        payload = encode_tlv_metrics(metrics)

        self.assertEqual(
            payload,
            bytes.fromhex("12 02 05 DC")
        )

        self.assertEqual(
            decode_tlv_metrics(payload),
            metrics
        )

    def test_invalid_zero_length_rtt(self):
        """Reject zero-length TLVs for unsupported metrics."""

        payload = bytes.fromhex("10 00")

        with self.assertRaises(ValueError):
            decode_tlv_metrics(payload)

    def test_duplicate_pmtu(self):
        """Reject duplicate PMTU fields."""

        payload = bytes.fromhex(
            "12 00 12 02 05 DC"
        )

        with self.assertRaises(ValueError):
            decode_tlv_metrics(payload)

    def test_diagnosis_with_unavailable_pmtu(self):
        """Complete diagnosis after TNDP message round trip."""

        metrics = {
            "gateway_reachable": True,
            "internet_reachable": True,
            "dns_success": True,
            "packet_loss_percent": 0,
            "rtt_ms": 25,
            "path_mtu": None,
            "expected_mtu": 1500,
            "dns_response_time_ms": 20,
            "dns_resolver_results": {
                "8.8.8.8": True,
                "1.1.1.1": True
            }
        }

        payload = encode_tlv_metrics(metrics)

        message = create_message(
            RESP_METRIC_REPORT,
            payload
        )

        header, received_payload = parse_message(message)

        self.assertEqual(
            header[2],
            RESP_METRIC_REPORT
        )

        decoded_metrics = decode_tlv_metrics(
            received_payload
        )

        self.assertIsNone(
            decoded_metrics["path_mtu"]
        )

        report = generate_diagnostic_report(
            decoded_metrics
        )

        self.assertEqual(
            report["status"],
            "COMPLETED"
        )

        self.assertEqual(
            report["root_cause"],
            "NO_ISSUE_DETECTED"
        )

        self.assertIn(
            "Path MTU could not be measured. "
            "PMTU probing may be unsupported or filtered.",
            report["warnings"]
        )


if __name__ == "__main__":
    unittest.main()

import unittest

from protocol.tndp import (
    encode_tlv_metrics,
    decode_tlv_metrics,
    create_message,
    parse_message,
    RESP_METRIC_REPORT
)

from diagnostic_engine.engine import (
    generate_diagnostic_report
)


class TestMissingMetrics(unittest.TestCase):

    def test_unavailable_pmtu_encoding(self):
        """Encode unavailable PMTU as a zero-length TLV."""

        metrics = {"path_mtu": None}

        payload = encode_tlv_metrics(metrics)

        self.assertEqual(
            payload,
            bytes.fromhex("12 00")
        )

    def test_unavailable_pmtu_decoding(self):
        """Decode a zero-length PMTU TLV as None."""

        payload = bytes.fromhex("12 00")

        metrics = decode_tlv_metrics(payload)

        self.assertIn("path_mtu", metrics)
        self.assertIsNone(metrics["path_mtu"])

    def test_missing_pmtu_field(self):
        """Distinguish absent PMTU from unavailable PMTU."""

        payload = encode_tlv_metrics({})
        metrics = decode_tlv_metrics(payload)

        self.assertNotIn("path_mtu", metrics)

    def test_valid_pmtu_encoding(self):
        """Preserve the standard PMTU representation."""

        metrics = {"path_mtu": 1500}

        payload = encode_tlv_metrics(metrics)

        self.assertEqual(
            payload,
            bytes.fromhex("12 02 05 DC")
        )

        self.assertEqual(
            decode_tlv_metrics(payload),
            metrics
        )

    def test_invalid_zero_length_rtt(self):
        """Reject zero-length TLVs for unsupported metrics."""

        payload = bytes.fromhex("10 00")

        with self.assertRaises(ValueError):
            decode_tlv_metrics(payload)

    def test_duplicate_pmtu(self):
        """Reject duplicate PMTU fields."""

        payload = bytes.fromhex(
            "12 00 12 02 05 DC"
        )

        with self.assertRaises(ValueError):
            decode_tlv_metrics(payload)

    def test_diagnosis_with_unavailable_pmtu(self):
        """Complete diagnosis after TNDP message round trip."""

        metrics = {
            "gateway_reachable": True,
            "internet_reachable": True,
            "dns_success": True,
            "packet_loss_percent": 0,
            "rtt_ms": 25,
            "path_mtu": None,
            "expected_mtu": 1500,
            "dns_response_time_ms": 20,
            "dns_resolver_results": {
                "8.8.8.8": True,
                "1.1.1.1": True
            }
        }

        payload = encode_tlv_metrics(metrics)

        message = create_message(
            RESP_METRIC_REPORT,
            payload
        )

        header, received_payload = parse_message(message)

        self.assertEqual(
            header[2],
            RESP_METRIC_REPORT
        )

        decoded_metrics = decode_tlv_metrics(
            received_payload
        )

        self.assertIsNone(
            decoded_metrics["path_mtu"]
        )

        report = generate_diagnostic_report(
            decoded_metrics
        )

        self.assertEqual(
            report["status"],
            "COMPLETED"
        )

        self.assertEqual(
            report["root_cause"],
            "NO_ISSUE_DETECTED"
        )

        self.assertIn(
            "Path MTU could not be measured. "
            "PMTU probing may be unsupported or filtered.",
            report["warnings"]
        )


if __name__ == "__main__":
    unittest.main()
