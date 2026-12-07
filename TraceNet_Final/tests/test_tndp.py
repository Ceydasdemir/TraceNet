
import unittest

from protocol.tndp import (
    create_header,
    parse_header,
    create_message,
    parse_message,
    encode_metrics,
    decode_metrics,
    REQ_DIAGNOSTIC_START,
    RESP_METRIC_REPORT,
    MAX_PAYLOAD_SIZE
)


class TestTNDP(unittest.TestCase):

    def test_header_size(self):
        header = create_header(REQ_DIAGNOSTIC_START, 0)
        self.assertEqual(len(header), 8)

    def test_header_parsing(self):
        header = create_header(REQ_DIAGNOSTIC_START, 0)
        parsed = parse_header(header)

        self.assertEqual(parsed[0], b"TN")
        self.assertEqual(parsed[1], 1)
        self.assertEqual(parsed[2], REQ_DIAGNOSTIC_START)

    def test_invalid_magic_bytes(self):
        header = create_header(REQ_DIAGNOSTIC_START, 0)
        invalid_header = b"XX" + header[2:]

        with self.assertRaises(ValueError):
            parse_header(invalid_header)

    def test_message_creation_and_parsing(self):
        payload = b"RTT=25ms"

        message = create_message(RESP_METRIC_REPORT, payload)
        header, received_payload = parse_message(message)

        self.assertEqual(header[2], RESP_METRIC_REPORT)
        self.assertEqual(received_payload, payload)

    def test_invalid_payload_length(self):
        payload = b"RTT=25ms"
        message = create_message(RESP_METRIC_REPORT, payload)

        invalid_message = message[:-2]

        with self.assertRaises(ValueError):
            parse_message(invalid_message)

    def test_metrics_encoding_decoding(self):
        metrics = {
            "rtt_ms": 25.0,
            "packet_loss_percent": 0.0
        }

        encoded = encode_metrics(metrics)
        decoded = decode_metrics(encoded)

        self.assertEqual(decoded, metrics)

    # Additional robustness tests

    def test_invalid_message_type(self):
        with self.assertRaises(ValueError):
            create_header(0xFF, 0)

    def test_invalid_header_version(self):
        header = create_header(REQ_DIAGNOSTIC_START, 0)
        invalid = header[:2] + b"\x02" + header[3:]

        with self.assertRaises(ValueError):
            parse_header(invalid)

    def test_invalid_reserved_field(self):
        header = create_header(REQ_DIAGNOSTIC_START, 0)
        invalid = header[:6] + b"\x00\x01"

        with self.assertRaises(ValueError):
            parse_header(invalid)

    def test_oversized_payload(self):
        payload = b"A" * (MAX_PAYLOAD_SIZE + 1)

        with self.assertRaises(ValueError):
            create_message(RESP_METRIC_REPORT, payload)

    def test_maximum_payload_size(self):
        payload = b"A" * MAX_PAYLOAD_SIZE

        message = create_message(RESP_METRIC_REPORT, payload)
        header, received_payload = parse_message(message)

        self.assertEqual(header[3], MAX_PAYLOAD_SIZE)
        self.assertEqual(received_payload, payload)

    def test_invalid_json(self):
        invalid_payload = b'{"rtt_ms": 25.0'

        with self.assertRaises(ValueError):
            decode_metrics(invalid_payload)

    def test_invalid_utf8(self):
        invalid_payload = b"\xff\xfe"

        with self.assertRaises(ValueError):
            decode_metrics(invalid_payload)

    def test_non_dictionary_json(self):
        payload = b'[1, 2, 3]'

        with self.assertRaises(ValueError):
            decode_metrics(payload)

    def test_extra_payload_bytes(self):
        message = create_message(
            RESP_METRIC_REPORT,
            b"RTT=25ms"
        )

        invalid_message = message + b"EXTRA"

        with self.assertRaises(ValueError):
            parse_message(invalid_message)

    def test_invalid_payload_data_type(self):
        with self.assertRaises(TypeError):
            create_message(RESP_METRIC_REPORT, "RTT=25ms")
