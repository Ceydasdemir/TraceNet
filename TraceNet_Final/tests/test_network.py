
import socket
import struct
import threading
import unittest
from contextlib import closing

from network.server import (
    receive_exact,
    receive_tndp_message,
    handle_client
)

from protocol.tndp import (
    create_message,
    parse_message,
    encode_metrics,
    decode_metrics,
    encode_tlv_metrics,
    decode_tlv_metrics,
    REQ_DIAGNOSTIC_START,
    RESP_METRIC_REPORT,
    RESP_ROOT_CAUSE_DIAGNOSIS,
    ERR_PROBE_FAILED
)


class TestNetworkIntegration(unittest.TestCase):

    def setUp(self):
        # Simulated measurements for reproducible tests.
        self.metrics = {
            "gateway_reachable": True,
            "internet_reachable": True,
            "packet_loss_percent": 20.0,
            "rtt_ms": 36,
            "dns_success": True,
            "dns_resolver_results": {
                "8.8.8.8": True,
                "1.1.1.1": True
            },
            "dns_response_time_ms": 20,
            "path_mtu": 1400,
            "expected_mtu": 1500
        }

    def test_receive_exact(self):
        """Read exactly the requested number of bytes."""

        sender, receiver = socket.socketpair()

        with closing(sender), closing(receiver):
            sender.sendall(b"TRACENET")

            result = receive_exact(receiver, 8)

            self.assertEqual(result, b"TRACENET")

    def test_receive_tndp_message(self):
        """Receive and decode a complete TLV message."""

        message = create_message(
            RESP_METRIC_REPORT,
            encode_tlv_metrics(self.metrics)
        )

        sender, receiver = socket.socketpair()

        with closing(sender), closing(receiver):
            sender.sendall(message)

            received_message = receive_tndp_message(
                receiver
            )

        self.assertEqual(received_message, message)

        header, payload = parse_message(received_message)

        self.assertEqual(header[2], RESP_METRIC_REPORT)

        self.assertEqual(
            decode_tlv_metrics(payload),
            self.metrics
        )

    def test_header_and_payload_length(self):
        """Check the 8-byte header and TLV payload length."""

        payload = encode_tlv_metrics(self.metrics)

        message = create_message(
            RESP_METRIC_REPORT,
            payload
        )

        header_size = struct.calcsize("!2sBBHH")

        header = struct.unpack(
            "!2sBBHH",
            message[:header_size]
        )

        self.assertEqual(header_size, 8)
        self.assertEqual(header[0], b"TN")
        self.assertEqual(header[1], 1)
        self.assertEqual(header[2], RESP_METRIC_REPORT)
        self.assertEqual(header[3], len(payload))
        self.assertEqual(header[4], 0)

    def test_tlv_round_trip(self):
        """Verify encoding and decoding of all metric fields."""

        payload = encode_tlv_metrics(self.metrics)

        decoded = decode_tlv_metrics(payload)

        self.assertEqual(decoded, self.metrics)

    def test_tlv_empty_metrics(self):
        """Verify encoding and decoding of empty metrics."""

        metrics = {}

        payload = encode_tlv_metrics(metrics)
        decoded = decode_tlv_metrics(payload)

        self.assertEqual(decoded, metrics)

    def test_tlv_partial_metrics(self):
        """Verify handling of partially available metrics."""

        metrics = {
            "gateway_reachable": True,
            "rtt_ms": 25
        }

        payload = encode_tlv_metrics(metrics)
        decoded = decode_tlv_metrics(payload)

        self.assertEqual(decoded, metrics)

    def test_tlv_invalid_length(self):
        """Reject a TLV with the wrong value length."""

        # RTT must contain exactly four value bytes.
        invalid_payload = bytes.fromhex(
            "10 02 00 24"
        )

        with self.assertRaises(ValueError):
            decode_tlv_metrics(invalid_payload)

    def test_tlv_duplicate_metric(self):
        """Reject duplicate TLV fields."""

        invalid_payload = bytes.fromhex(
            "11 01 14 11 01 14"
        )

        with self.assertRaises(ValueError):
            decode_tlv_metrics(invalid_payload)

    def _run_tcp_exchange(self, outgoing_messages):
        """
        Run a temporary TCP server and exchange TNDP messages.

        Uses an OS-assigned localhost port, so no manually
        started server is required for these tests.
        """

        server_errors = []
        response = None

        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as listener:

            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)

            host, port = listener.getsockname()

            def serve_one_client():
                try:
                    connection, address = listener.accept()

                    with connection:
                        connection.settimeout(5)
                        handle_client(connection, address)

                except Exception as exc:
                    server_errors.append(exc)

            server_thread = threading.Thread(
                target=serve_one_client,
                daemon=True
            )

            server_thread.start()

            try:
                with socket.create_connection(
                    (host, port),
                    timeout=5
                ) as client:

                    client.settimeout(5)

                    for message in outgoing_messages:
                        client.sendall(message)

                    response = receive_tndp_message(client)

            finally:
                server_thread.join(timeout=5)

            self.assertFalse(
                server_thread.is_alive(),
                "Server thread did not finish"
            )

            if server_errors:
                raise server_errors[0]

        return parse_message(response)

    def test_tcp_client_server_diagnosis(self):
        """Verify diagnosis through a real local TCP connection."""

        start_message = create_message(
            REQ_DIAGNOSTIC_START,
            b""
        )

        metrics_message = create_message(
            RESP_METRIC_REPORT,
            encode_tlv_metrics(self.metrics)
        )

        response_header, response_payload = (
            self._run_tcp_exchange([
                start_message,
                metrics_message
            ])
        )

        self.assertEqual(
            response_header[2],
            RESP_ROOT_CAUSE_DIAGNOSIS
        )

        report = decode_metrics(response_payload)

        self.assertEqual(report["status"], "COMPLETED")

        self.assertIn(
            "HIGH_PACKET_LOSS",
            report["detected_issues"]
        )

        self.assertIn(
            "PATH_MTU_CONSTRAINT",
            report["detected_issues"]
        )

        self.assertEqual(
            report["root_cause"],
            "HIGH_PACKET_LOSS"
        )

        self.assertEqual(
            report["severity"],
            "HIGH"
        )

    def test_tcp_direct_metric_report(self):
        """Verify direct TLV report without Diagnostic Start."""

        message = create_message(
            RESP_METRIC_REPORT,
            encode_tlv_metrics(self.metrics)
        )

        header, payload = self._run_tcp_exchange([message])

        self.assertEqual(
            header[2],
            RESP_ROOT_CAUSE_DIAGNOSIS
        )

        report = decode_metrics(payload)

        self.assertEqual(report["status"], "COMPLETED")
        self.assertEqual(report["root_cause"], "HIGH_PACKET_LOSS")

    def test_error_response(self):
        """
        Verify the server's public error-response function.

        The production server's start_server() catches
        ValueError and calls send_error_response().
        """

        from network.server import send_error_response

        sender, receiver = socket.socketpair()

        with closing(sender), closing(receiver):

            send_error_response(
                sender,
                "INVALID_REQUEST",
                "Test invalid request"
            )

            response = receive_tndp_message(receiver)

        header, payload = parse_message(response)

        self.assertEqual(
            header[2],
            ERR_PROBE_FAILED
        )

        error = decode_metrics(payload)

        self.assertEqual(
            error["error_code"],
            "INVALID_REQUEST"
        )

        self.assertEqual(
            error["message"],
            "Test invalid request"
        )


if __name__ == "__main__":
    unittest.main()
