
import unittest
from unittest.mock import patch, MagicMock

from network.client import (
    create_simulated_probe_report,
    collect_live_probe_report,
    receive_exact,
    receive_tndp_message,
    main
)

from protocol.tndp import (
    create_message,
    parse_message,
    encode_metrics,
    decode_tlv_metrics,
    REQ_DIAGNOSTIC_START,
    RESP_METRIC_REPORT,
    RESP_ROOT_CAUSE_DIAGNOSIS,
    ERR_PROBE_FAILED
)


class TestClient(unittest.TestCase):

    def setUp(self):

        self.metrics = {
            "gateway_reachable": True,
            "internet_reachable": True,
            "dns_success": True,
            "packet_loss_percent": 0,
            "rtt_ms": 25,
            "path_mtu": 1500,
            "expected_mtu": 1500
        }

        self.diagnostic_result = {
            "status": "COMPLETED",
            "detected_issues": ["NO_ISSUE_DETECTED"],
            "root_cause": "NO_ISSUE_DETECTED",
            "severity": "LOW",
            "description": "No issue detected.",
            "warnings": []
        }

    def test_simulated_probe_report(self):
        """Verify the structure of simulated measurements."""

        report = create_simulated_probe_report()

        self.assertTrue(
            report["gateway_ping"]["reachable"]
        )

        self.assertEqual(
            report["target_ping"]["loss_pct"], 20.0
        )

        self.assertEqual(
            report["pmtud"]["pmtu"], 1400
        )

    @patch("network.client.sys.platform", "win32")
    def test_live_mode_on_windows(self):
        """Reject unsupported live raw socket measurements."""

        with self.assertRaises(RuntimeError):
            collect_live_probe_report("8.8.8.8")

    def test_receive_exact_partial_data(self):
        """Handle data arriving in multiple TCP chunks."""

        sock = MagicMock()

        sock.recv.side_effect = [
            b"TRA",
            b"CEN",
            b"ET"
        ]

        result = receive_exact(sock, 8)

        self.assertEqual(result, b"TRACENET")

    def test_receive_exact_connection_closed(self):
        """Detect a connection closed before all data arrives."""

        sock = MagicMock()

        sock.recv.side_effect = [
            b"TN",
            b""
        ]

        with self.assertRaises(ConnectionError):
            receive_exact(sock, 8)

    def test_receive_timeout(self):
        """Propagate socket timeout errors."""

        sock = MagicMock()

        sock.recv.side_effect = TimeoutError(
            "Connection timed out"
        )

        with self.assertRaises(TimeoutError):
            receive_exact(sock, 8)

    def test_receive_tndp_message(self):
        """Receive a complete TNDP diagnostic response."""

        payload = encode_metrics(
            self.diagnostic_result
        )

        message = create_message(
            RESP_ROOT_CAUSE_DIAGNOSIS,
            payload
        )

        sock = MagicMock()

        sock.recv.side_effect = [
            message[:8],
            message[8:]
        ]

        result = receive_tndp_message(sock)

        self.assertEqual(result, message)

    @patch("network.client.collect_metrics")
    @patch("network.client.socket.create_connection")
    def test_connection_failure(
        self,
        mock_connection,
        mock_collect
    ):
        """Handle failure to connect to the TNDP server."""

        mock_collect.return_value = self.metrics.copy()

        mock_connection.side_effect = ConnectionError(
            "Server unavailable"
        )

        with self.assertRaises(ConnectionError):
            main(simulate=True)

    @patch("network.client.collect_metrics")
    @patch("network.client.socket.create_connection")
    @patch("network.client.receive_tndp_message")
    def test_server_error_response(
        self,
        mock_receive,
        mock_connection,
        mock_collect
    ):
        """Handle a TNDP error response from the server."""

        mock_collect.return_value = self.metrics.copy()

        mock_receive.return_value = create_message(
            ERR_PROBE_FAILED,
            encode_metrics({
                "error_code": "INVALID_REQUEST",
                "message": "Invalid metrics"
            })
        )

        with self.assertRaises(RuntimeError):
            main(simulate=True)

    @patch("network.client.collect_metrics")
    @patch("network.client.socket.create_connection")
    @patch("network.client.receive_tndp_message")
    def test_unexpected_response_type(
        self,
        mock_receive,
        mock_connection,
        mock_collect
    ):
        """Reject unexpected TNDP response types."""

        mock_collect.return_value = self.metrics.copy()

        mock_receive.return_value = create_message(
            RESP_METRIC_REPORT,
            b""
        )

        with self.assertRaises(ValueError):
            main(simulate=True)

    @patch("network.client.collect_metrics")
    @patch("network.client.socket.create_connection")
    @patch("network.client.receive_tndp_message")
    def test_successful_diagnostic_response(
        self,
        mock_receive,
        mock_connection,
        mock_collect
    ):
        """Verify a successful client diagnostic session."""

        mock_collect.return_value = self.metrics.copy()

        mock_receive.return_value = create_message(
            RESP_ROOT_CAUSE_DIAGNOSIS,
            encode_metrics(self.diagnostic_result)
        )

        result = main(simulate=True)

        self.assertEqual(
            result["status"],
            "COMPLETED"
        )

        self.assertEqual(
            result["root_cause"],
            "NO_ISSUE_DETECTED"
        )

        client_socket = (
            mock_connection.return_value
            .__enter__.return_value
        )

        self.assertEqual(
            client_socket.sendall.call_count,
            2
        )

        sent_messages = client_socket.sendall.call_args_list

        start_header, start_payload = parse_message(
            sent_messages[0].args[0]
        )

        metrics_header, metrics_payload = parse_message(
            sent_messages[1].args[0]
        )

        self.assertEqual(
            start_header[2],
            REQ_DIAGNOSTIC_START
        )

        self.assertEqual(start_payload, b"")

        self.assertEqual(
            metrics_header[2],
            RESP_METRIC_REPORT
        )

        self.assertEqual(
            decode_tlv_metrics(metrics_payload),
            self.metrics
        )

        client_socket.settimeout.assert_called_once_with(15)

    @patch("network.client.collect_live_probe_report")
    @patch("network.client.create_simulated_probe_report")
    @patch("network.client.collect_metrics")
    @patch("network.client.socket.create_connection")
    @patch("network.client.receive_tndp_message")
    def test_live_mode_selection(
        self,
        mock_receive,
        mock_connection,
        mock_collect,
        mock_simulated_probe,
        mock_live_probe
    ):
        """Verify that live mode does not use simulated data."""

        mock_live_probe.return_value = {
            "test_probe": True
        }

        mock_collect.return_value = self.metrics.copy()

        mock_receive.return_value = create_message(
            RESP_ROOT_CAUSE_DIAGNOSIS,
            encode_metrics(self.diagnostic_result)
        )

        main(simulate=False)

        mock_live_probe.assert_called_once_with(
            "8.8.8.8"
        )

        mock_simulated_probe.assert_not_called()

        self.assertEqual(
            mock_collect.call_args.kwargs["probe_report"],
            mock_live_probe.return_value
        )


if __name__ == "__main__":
    unittest.main()
