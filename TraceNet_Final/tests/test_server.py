
import socket
import unittest
from unittest.mock import patch, MagicMock

from network.server import (
    handle_client_session,
    safe_send_error_response,
    receive_metric_report,
    SOCKET_TIMEOUT
)

from protocol.tndp import (
    create_message,
    parse_message,
    encode_metrics,
    decode_metrics,
    encode_tlv_metrics,
    REQ_DIAGNOSTIC_START,
    RESP_METRIC_REPORT,
    RESP_ROOT_CAUSE_DIAGNOSIS,
    ERR_PROBE_FAILED
)


class TestServer(unittest.TestCase):

    def setUp(self):

        self.client_socket = MagicMock()
        self.client_address = ("127.0.0.1", 50000)

        self.metrics = {
            "gateway_reachable": True,
            "internet_reachable": True,
            "dns_success": True,
            "packet_loss_percent": 0,
            "rtt_ms": 25,
            "path_mtu": 1500,
            "expected_mtu": 1500
        }

    def test_successful_client_session(self):
        """Verify successful diagnostic response."""

        message = create_message(
            RESP_METRIC_REPORT,
            encode_tlv_metrics(self.metrics)
        )

        self.client_socket.recv.side_effect = [
            message[:8],
            message[8:]
        ]

        handle_client_session(
            self.client_socket,
            self.client_address
        )

        self.client_socket.settimeout.assert_called_once_with(
            SOCKET_TIMEOUT
        )

        response = (
            self.client_socket.sendall.call_args.args[0]
        )

        header, payload = parse_message(response)

        self.assertEqual(
            header[2],
            RESP_ROOT_CAUSE_DIAGNOSIS
        )

        report = decode_metrics(payload)

        self.assertEqual(
            report["status"],
            "COMPLETED"
        )

        self.assertEqual(
            report["root_cause"],
            "NO_ISSUE_DETECTED"
        )

    @patch("network.server.handle_client")
    @patch("network.server.safe_send_error_response")
    def test_invalid_request(
        self,
        mock_error,
        mock_handle
    ):
        """Return INVALID_REQUEST for invalid input."""

        mock_handle.side_effect = ValueError(
            "Invalid metrics"
        )

        handle_client_session(
            self.client_socket,
            self.client_address
        )

        mock_error.assert_called_once_with(
            self.client_socket,
            "INVALID_REQUEST",
            "Invalid metrics"
        )

    @patch("network.server.safe_send_error_response")
    def test_invalid_header(self, mock_error):
        """Reject invalid TNDP magic bytes."""

        message = create_message(
            REQ_DIAGNOSTIC_START,
            b""
        )

        invalid_header = b"XX" + message[2:]

        self.client_socket.recv.return_value = (
            invalid_header
        )

        handle_client_session(
            self.client_socket,
            self.client_address
        )

        mock_error.assert_called_once()

        self.assertEqual(
            mock_error.call_args.args[1],
            "INVALID_REQUEST"
        )

    @patch("network.server.safe_send_error_response")
    def test_invalid_tlv(self, mock_error):
        """Reject malformed TLV payloads."""

        invalid_payload = bytes.fromhex(
            "10 02 00 24"
        )

        message = create_message(
            RESP_METRIC_REPORT,
            invalid_payload
        )

        self.client_socket.recv.side_effect = [
            message[:8],
            message[8:]
        ]

        handle_client_session(
            self.client_socket,
            self.client_address
        )

        mock_error.assert_called_once()

        self.assertEqual(
            mock_error.call_args.args[1],
            "INVALID_REQUEST"
        )

    @patch("network.server.safe_send_error_response")
    def test_connection_closed(self, mock_error):
        """Handle premature client disconnection."""

        self.client_socket.recv.return_value = b""

        handle_client_session(
            self.client_socket,
            self.client_address
        )

        mock_error.assert_called_once_with(
            self.client_socket,
            "COMMUNICATION_ERROR",
            "TNDP communication failed"
        )

    @patch("network.server.safe_send_error_response")
    def test_socket_timeout(self, mock_error):
        """Handle socket timeout without crashing."""

        self.client_socket.recv.side_effect = (
            socket.timeout("Timed out")
        )

        handle_client_session(
            self.client_socket,
            self.client_address
        )

        mock_error.assert_called_once_with(
            self.client_socket,
            "COMMUNICATION_ERROR",
            "TNDP communication failed"
        )

    @patch("network.server.handle_client")
    @patch("network.server.safe_send_error_response")
    @patch("network.server.logger")
    def test_internal_error(
        self,
        mock_logger,
        mock_error,
        mock_handle
    ):
        """Handle unexpected application errors."""

        mock_handle.side_effect = RuntimeError(
            "Unexpected diagnostic failure"
        )

        handle_client_session(
            self.client_socket,
            self.client_address
        )

        mock_error.assert_called_once_with(
            self.client_socket,
            "INTERNAL_ERROR",
            "An unexpected diagnostic error occurred"
        )

        mock_logger.exception.assert_called_once()

    @patch("network.server.send_error_response")
    def test_error_response_transmission_failure(
        self,
        mock_send_error
    ):
        """Prevent error transmission failures from propagating."""

        mock_send_error.side_effect = OSError(
            "Connection unavailable"
        )

        result = safe_send_error_response(
            self.client_socket,
            "COMMUNICATION_ERROR",
            "Connection failed"
        )

        self.assertFalse(result)

    def test_probe_failure_message(self):
        """End the session when the client reports probe failure."""

        message = create_message(
            ERR_PROBE_FAILED,
            encode_metrics({
                "message": "Probe measurement failed"
            })
        )

        self.client_socket.recv.side_effect = [
            message[:8],
            message[8:]
        ]

        result = receive_metric_report(
            self.client_socket
        )

        self.assertIsNone(result)

        self.client_socket.sendall.assert_not_called()

    @patch("network.server.handle_client")
    @patch("network.server.safe_send_error_response")
    def test_independent_client_sessions(
        self,
        mock_error,
        mock_handle
    ):
        """Verify that one failed session does not block another."""

        first_client = MagicMock()
        second_client = MagicMock()

        mock_handle.side_effect = [
            ValueError("Invalid first request"),
            None
        ]

        handle_client_session(
            first_client,
            ("127.0.0.1", 50001)
        )

        handle_client_session(
            second_client,
            ("127.0.0.1", 50002)
        )

        self.assertEqual(
            mock_handle.call_count,
            2
        )

        mock_error.assert_called_once_with(
            first_client,
            "INVALID_REQUEST",
            "Invalid first request"
        )

        first_client.__exit__.assert_called_once()
        second_client.__exit__.assert_called_once()


if __name__ == "__main__":
    unittest.main()
