import socket
import struct
import unittest
from unittest.mock import MagicMock, patch

from dns_engine.dns_engine import (
    benchmark_resolver,
    build_dns_report,
    build_header,
    build_query,
    encode_domain_name,
    parse_answers,
    parse_header,
    query_resolver,
    skip_name,
)
from integration.collector import convert_dns_report


def make_dns_response(
    query_id,
    domain_name="example.com",
    rcode=0,
    tc=0,
    qr=1,
    answers=None,
    compressed=True,
):
    """Build a raw DNS response packet for testing."""
    if answers is None:
        answers = []

    flags = (qr << 15) | (1 << 8) | (1 << 7) | (tc << 9) | (rcode & 0xF)
    header = struct.pack("!HHHHHH", query_id, flags, 1, len(answers), 0, 0)
    question = encode_domain_name(domain_name) + struct.pack("!HH", 1, 1)

    answer_bytes = b""
    for rtype, rdata in answers:
        if compressed:
            name_field = b"\xc0\x0c"
        else:
            name_field = encode_domain_name(domain_name)
        answer_bytes += (
            name_field
            + struct.pack("!HHIH", rtype, 1, 60, len(rdata))
            + rdata
        )

    return header + question + answer_bytes


class TestDNSParser(unittest.TestCase):
    """Unit tests for DNS packet encoding and parsing."""

    def test_encode_domain_name_standard(self):
        encoded = encode_domain_name("google.com")
        self.assertEqual(encoded, b"\x06google\x03com\x00")

    def test_encode_domain_name_trailing_dot(self):
        encoded = encode_domain_name("google.com.")
        self.assertEqual(encoded, b"\x06google\x03com\x00")

    def test_encode_domain_name_root(self):
        self.assertEqual(encode_domain_name(""), b"\x00")

    def test_encode_domain_name_invalid_label_length(self):
        long_label = "a" * 64 + ".com"
        with self.assertRaises(ValueError):
            encode_domain_name(long_label)

    def test_build_query_structure(self):
        pkt = build_query("example.com", 0x1234)
        header = parse_header(pkt[:12])
        self.assertEqual(header["id"], 0x1234)
        self.assertEqual(header["qr"], 0)
        self.assertEqual(header["rd"], 1)
        self.assertEqual(header["question_count"], 1)
        self.assertEqual(header["answer_count"], 0)
        qtype, qclass = struct.unpack("!HH", pkt[-4:])
        self.assertEqual((qtype, qclass), (1, 1))

    def test_parse_header_flags_and_counts(self):
        flags = (1 << 15) | (1 << 9) | (1 << 8) | (1 << 7) | 3
        raw = struct.pack("!HHHHHH", 0xABCD, flags, 1, 2, 0, 0)
        parsed = parse_header(raw)
        self.assertEqual(parsed["id"], 0xABCD)
        self.assertEqual(parsed["qr"], 1)
        self.assertEqual(parsed["tc"], 1)
        self.assertEqual(parsed["rd"], 1)
        self.assertEqual(parsed["ra"], 1)
        self.assertEqual(parsed["rcode"], 3)
        self.assertEqual(parsed["question_count"], 1)
        self.assertEqual(parsed["answer_count"], 2)

    def test_parse_header_too_short(self):
        with self.assertRaises(ValueError):
            parse_header(b"\x00" * 11)

    def test_skip_name_uncompressed_and_compressed(self):
        pkt = b"\x00" * 12 + b"\x03www\x07example\x03com\x00" + b"\xc0\x0c"
        self.assertEqual(skip_name(pkt, 12), 29)
        self.assertEqual(skip_name(pkt, 29), 31)

    def test_skip_name_truncated_raises(self):
        with self.assertRaises(ValueError):
            skip_name(b"\x05abc", 0)

    def test_parse_answers_multiple_a_records(self):
        answers = [
            (1, socket.inet_aton("93.184.216.34")),
            (1, socket.inet_aton("93.184.216.35")),
        ]
        resp = make_dns_response(0x0001, "example.com", answers=answers)
        ips = parse_answers(resp, 2)
        self.assertEqual(ips, ["93.184.216.34", "93.184.216.35"])

    def test_parse_answers_ignores_non_a_records(self):
        cname_rdata = encode_domain_name("alias.example.com")
        answers = [
            (5, cname_rdata),
            (1, socket.inet_aton("1.2.3.4")),
        ]
        resp = make_dns_response(0x0002, "www.example.com", answers=answers)
        ips = parse_answers(resp, 2)
        self.assertEqual(ips, ["1.2.3.4"])

    def test_parse_answers_truncated_record_raises(self):
        resp = make_dns_response(
            0x0003, "example.com", answers=[(1, socket.inet_aton("1.2.3.4"))]
        )
        with self.assertRaises(ValueError):
            parse_answers(resp[:-2], 1)


class TestDNSFailures(unittest.TestCase):
    """Unit tests for DNS failure scenarios using mocked UDP sockets."""

    def _mock_socket_with_response(self, response_bytes):
        mock_sock = MagicMock()
        mock_sock.__enter__.return_value = mock_sock
        mock_sock.recvfrom.return_value = (response_bytes, ("8.8.8.8", 53))
        return mock_sock

    @patch("dns_engine.dns_engine.random.randint", return_value=0x1111)
    @patch("dns_engine.dns_engine.socket.socket")
    def test_ok_response(self, mock_socket_cls, _mock_rand):
        resp = make_dns_response(
            0x1111, "google.com", rcode=0, answers=[(1, socket.inet_aton("142.250.185.78"))]
        )
        mock_socket_cls.return_value = self._mock_socket_with_response(resp)

        res = query_resolver("google.com", "8.8.8.8")
        self.assertEqual(res["status"], "OK")
        self.assertEqual(res["ip_list"], ["142.250.185.78"])
        self.assertIsNotNone(res["rtt_ms"])

    @patch("dns_engine.dns_engine.random.randint", return_value=0x2222)
    @patch("dns_engine.dns_engine.socket.socket")
    def test_nxdomain(self, mock_socket_cls, _mock_rand):
        resp = make_dns_response(0x2222, "nonexistent.invalid", rcode=3)
        mock_socket_cls.return_value = self._mock_socket_with_response(resp)

        res = query_resolver("nonexistent.invalid", "8.8.8.8")
        self.assertEqual(res["status"], "NXDOMAIN")
        self.assertEqual(res["ip_list"], [])

    @patch("dns_engine.dns_engine.random.randint", return_value=0x3333)
    @patch("dns_engine.dns_engine.socket.socket")
    def test_servfail(self, mock_socket_cls, _mock_rand):
        resp = make_dns_response(0x3333, "servfail.test", rcode=2)
        mock_socket_cls.return_value = self._mock_socket_with_response(resp)

        res = query_resolver("servfail.test", "1.1.1.1")
        self.assertEqual(res["status"], "SERVFAIL")
        self.assertEqual(res["ip_list"], [])

    @patch("dns_engine.dns_engine.socket.socket")
    def test_timeout(self, mock_socket_cls):
        mock_sock = MagicMock()
        mock_sock.__enter__.return_value = mock_sock
        mock_sock.recvfrom.side_effect = socket.timeout("timed out")
        mock_socket_cls.return_value = mock_sock

        res = query_resolver("google.com", "9.9.9.9")
        self.assertEqual(res["status"], "TIMEOUT")
        self.assertIsNone(res["rtt_ms"])
        self.assertEqual(res["ip_list"], [])

    @patch("dns_engine.dns_engine.socket.socket")
    def test_network_error(self, mock_socket_cls):
        mock_sock = MagicMock()
        mock_sock.__enter__.return_value = mock_sock
        mock_sock.sendto.side_effect = OSError("network unreachable")
        mock_socket_cls.return_value = mock_sock

        res = query_resolver("google.com", "9.9.9.9")
        self.assertEqual(res["status"], "NETWORK_ERROR")
        self.assertIsNone(res["rtt_ms"])

    @patch("dns_engine.dns_engine.random.randint", return_value=0x4444)
    @patch("dns_engine.dns_engine.socket.socket")
    def test_id_mismatch(self, mock_socket_cls, _mock_rand):
        resp = make_dns_response(0x9999, "google.com", rcode=0)
        mock_socket_cls.return_value = self._mock_socket_with_response(resp)

        res = query_resolver("google.com", "8.8.8.8")
        self.assertEqual(res["status"], "ID_MISMATCH")
        self.assertEqual(res["ip_list"], [])

    @patch("dns_engine.dns_engine.random.randint", return_value=0x5555)
    @patch("dns_engine.dns_engine.socket.socket")
    def test_truncated(self, mock_socket_cls, _mock_rand):
        resp = make_dns_response(0x5555, "google.com", rcode=0, tc=1)
        mock_socket_cls.return_value = self._mock_socket_with_response(resp)

        res = query_resolver("google.com", "8.8.8.8")
        self.assertEqual(res["status"], "TRUNCATED")
        self.assertEqual(res["ip_list"], [])

    @patch("dns_engine.dns_engine.random.randint", return_value=0x6666)
    @patch("dns_engine.dns_engine.socket.socket")
    def test_short_response_error(self, mock_socket_cls, _mock_rand):
        mock_socket_cls.return_value = self._mock_socket_with_response(b"\x66\x66\x81")

        res = query_resolver("google.com", "8.8.8.8")
        self.assertEqual(res["status"], "ERROR")


class TestDNSReportAccuracy(unittest.TestCase):
    """Tests for benchmark_resolver aggregation and report accuracy."""

    @patch("dns_engine.dns_engine.query_resolver")
    def test_last_query_timeout_does_not_fail_resolver(self, mock_query):
        mock_query.side_effect = [
            {"resolver": "8.8.8.8", "status": "OK", "rtt_ms": 10.0, "ip_list": ["1.2.3.4"]},
            {"resolver": "8.8.8.8", "status": "OK", "rtt_ms": 12.0, "ip_list": ["1.2.3.4"]},
            {"resolver": "8.8.8.8", "status": "OK", "rtt_ms": 14.0, "ip_list": ["1.2.3.4"]},
            {"resolver": "8.8.8.8", "status": "OK", "rtt_ms": 16.0, "ip_list": ["1.2.3.4"]},
            {"resolver": "8.8.8.8", "status": "TIMEOUT", "rtt_ms": None, "ip_list": []},
        ]

        stats = benchmark_resolver("google.com", "8.8.8.8", 5, sleep_interval=0)
        self.assertEqual(stats["status"], "OK")
        self.assertEqual(stats["sent"], 5)
        self.assertEqual(stats["received"], 4)
        self.assertAlmostEqual(stats["loss_pct"], 20.0)
        self.assertAlmostEqual(stats["min_ms"], 10.0)
        self.assertAlmostEqual(stats["max_ms"], 16.0)
        self.assertAlmostEqual(stats["avg_ms"], 13.0)
        self.assertAlmostEqual(stats["jitter_ms"], 2.0)

        # Verify integration collector treats resolver as healthy
        metrics = convert_dns_report([stats])
        self.assertTrue(metrics["dns_success"])
        self.assertTrue(metrics["dns_resolver_results"]["8.8.8.8"])

    @patch("dns_engine.dns_engine.query_resolver")
    def test_all_queries_timeout(self, mock_query):
        mock_query.return_value = {
            "resolver": "9.9.9.9", "status": "TIMEOUT", "rtt_ms": None, "ip_list": []
        }

        stats = benchmark_resolver("google.com", "9.9.9.9", 3, sleep_interval=0)
        self.assertEqual(stats["status"], "TIMEOUT")
        self.assertEqual(stats["sent"], 3)
        self.assertEqual(stats["received"], 0)
        self.assertAlmostEqual(stats["loss_pct"], 100.0)
        self.assertIsNone(stats["avg_ms"])
        self.assertIsNone(stats["jitter_ms"])

    @patch("dns_engine.dns_engine.query_resolver")
    def test_all_queries_nxdomain(self, mock_query):
        mock_query.return_value = {
            "resolver": "1.1.1.1", "status": "NXDOMAIN", "rtt_ms": 15.0, "ip_list": []
        }

        stats = benchmark_resolver("nonexistent.invalid", "1.1.1.1", 3, sleep_interval=0)
        self.assertEqual(stats["status"], "NXDOMAIN")
        self.assertEqual(stats["received"], 3)
        self.assertAlmostEqual(stats["loss_pct"], 0.0)

    def test_invalid_repeat_count(self):
        with self.assertRaises(ValueError):
            benchmark_resolver("google.com", "8.8.8.8", 0)


if __name__ == "__main__":
    unittest.main()
