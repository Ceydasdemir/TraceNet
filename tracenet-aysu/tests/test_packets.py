"""Unit tests for packet construction/parsing - no root required.

    python3 -m unittest discover -s tests -v
"""

import os
import socket
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from tracenet.probe import packets as P  # noqa: E402
from tracenet.probe.netutil import read_default_routes  # noqa: E402
from tracenet.probe.results import (EchoSample, PingResult, PmtuResult,  # noqa: E402
                                    ProbeReport)


def make_ip(src, dst, proto, payload, ttl=64, df=False):
    return P.build_ipv4_header(src=src, dst=dst, payload_length=len(payload),
                               protocol=proto, ttl=ttl, dont_fragment=df,
                               identification=0x1234) + payload


class ChecksumTests(unittest.TestCase):
    def test_rfc1071_example(self):
        # RFC 1071 section 3 example words: 0001 f203 f4f5 f6f7 -> sum ddf2, checksum 220d
        self.assertEqual(P.internet_checksum(bytes.fromhex("0001f203f4f5f6f7")), 0x220D)

    def test_odd_length_padded(self):
        self.assertEqual(P.internet_checksum(b"\x01"), P.internet_checksum(b"\x01\x00"))

    def test_known_ipv4_header(self):
        # Classic textbook header (checksum 0xb861)
        hdr = bytes.fromhex("450000730000400040110000c0a80001c0a800c7")
        self.assertEqual(P.internet_checksum(hdr), 0xB861)


class EchoTests(unittest.TestCase):
    def test_echo_request_layout_and_checksum(self):
        payload = P.build_payload(56, 1234.5)
        pkt = P.build_icmp_echo_request(0xBEEF, 7, payload)
        self.assertEqual(len(pkt), 8 + 56)
        t, c, _, ident, seq = struct.unpack("!BBHHH", pkt[:8])
        self.assertEqual((t, c, ident, seq), (8, 0, 0xBEEF, 7))
        self.assertTrue(P.checksum_ok(pkt))
        m = P.parse_icmp(pkt)
        self.assertTrue(m.checksum_valid)
        self.assertEqual((m.identifier, m.sequence), (0xBEEF, 7))
        self.assertEqual(P.payload_timestamp(m.body), 1234.5)

    def test_corruption_detected(self):
        pkt = bytearray(P.build_icmp_echo_request(1, 1, P.build_payload(32)))
        pkt[20] ^= 0xFF
        self.assertFalse(P.parse_icmp(bytes(pkt)).checksum_valid)

    def test_payload_padding(self):
        p = P.build_payload(300, 0.0)
        self.assertEqual(p[8:16], P.PAYLOAD_SIGNATURE)
        self.assertEqual(p[16:20], b"\x00\x01\x02\x03")
        self.assertEqual(len(p), 300)

    def test_received_echo_reply(self):
        reply = bytearray(P.build_icmp_echo_request(0x42, 3, P.build_payload(24)))
        reply[0] = 0
        reply[2:4] = b"\x00\x00"
        reply[2:4] = struct.pack("!H", P.internet_checksum(bytes(reply)))
        r = P.parse_received_icmp(make_ip("8.8.8.8", "10.0.0.2", 1, bytes(reply), ttl=117))
        self.assertEqual(r.ip.src, "8.8.8.8")
        self.assertEqual(r.ip.ttl, 117)
        self.assertEqual(r.icmp.type, P.ICMP_ECHO_REPLY)
        self.assertTrue(r.icmp.checksum_valid)


class IpHeaderTests(unittest.TestCase):
    def test_df_flag_and_checksum(self):
        hdr = P.build_ipv4_header(src="10.0.0.1", dst="10.0.0.2", payload_length=1480,   # 8 ICMP + 1472 data
                                  protocol=1, ttl=64, dont_fragment=True)
        self.assertTrue(P.checksum_ok(hdr))
        ip = P.parse_ipv4_header(hdr)
        self.assertTrue(ip.dont_fragment)
        self.assertEqual(ip.total_length, 1500)
        self.assertEqual(struct.unpack("!H", hdr[6:8])[0], 0x4000)   # DF bit on the wire

    def test_rejects_non_ipv4(self):
        with self.assertRaises(ValueError):
            P.parse_ipv4_header(b"\x60" + b"\x00" * 39)


def frag_needed_message(mtu, quoted_len=1500):
    """A router's ICMP 3/4 quoting our 1500-byte DF echo request."""
    echo = P.build_icmp_echo_request(0x1111, 9, P.build_payload(quoted_len - 28))
    original = make_ip("10.0.0.2", "93.184.216.34", 1, echo, df=True)
    quoted = original[:28]                                   # IP header + 8 bytes
    body = struct.pack("!BBHHH", 3, 4, 0, 0, mtu) + quoted
    body = body[:2] + struct.pack("!H", P.internet_checksum(body)) + body[4:]
    return make_ip("192.168.1.1", "10.0.0.2", 1, body)


class FragNeededTests(unittest.TestCase):
    def test_next_hop_mtu_and_quote(self):
        r = P.parse_received_icmp(frag_needed_message(1400))
        m = r.icmp
        self.assertTrue(m.checksum_valid)
        self.assertTrue(m.is_frag_needed)
        self.assertEqual(m.next_hop_mtu, 1400)
        q = m.quoted()
        self.assertEqual(q.ip.dst, "93.184.216.34")
        self.assertEqual(q.ip.total_length, 1500)
        self.assertTrue(q.ip.dont_fragment)
        self.assertEqual(q.icmp_type, P.ICMP_ECHO_REQUEST)
        self.assertEqual(q.icmp_id_seq, (0x1111, 9))
        self.assertEqual(r.ip.src, "192.168.1.1")

    def test_plateau_fallback(self):
        self.assertEqual(P.next_lower_plateau(1500), 1492)
        self.assertEqual(P.next_lower_plateau(1492), 1006)
        self.assertEqual(P.next_lower_plateau(60), 68)


class UdpTests(unittest.TestCase):
    def test_udp_checksum_roundtrip(self):
        seg = P.build_udp_datagram(src="10.0.0.2", dst="10.0.0.9", src_port=50000,
                                   dst_port=33434, payload=P.build_payload(32))
        self.assertEqual(struct.unpack("!HHH", seg[:6]), (50000, 33434, 8 + 32))
        self.assertTrue(P.udp_checksum_ok("10.0.0.2", "10.0.0.9", seg))
        self.assertFalse(P.udp_checksum_ok("10.0.0.3", "10.0.0.9", seg))

    def test_time_exceeded_quotes_udp_ports(self):
        seg = P.build_udp_datagram(src="10.0.0.2", dst="10.0.0.9", src_port=50000,
                                   dst_port=33440, payload=P.build_payload(32))
        orig = make_ip("10.0.0.2", "10.0.0.9", 17, seg, ttl=1)
        body = struct.pack("!BBHI", 11, 0, 0, 0) + orig[:28]
        body = body[:2] + struct.pack("!H", P.internet_checksum(body)) + body[4:]
        m = P.parse_icmp(body)
        self.assertTrue(m.checksum_valid)
        self.assertEqual(m.quoted().udp_ports, (50000, 33440))


class ResultTests(unittest.TestCase):
    def test_ping_statistics(self):
        r = PingResult(target="x", sent=4)
        r.samples = [EchoSample(1, 10.0), EchoSample(2, 20.0), EchoSample(3, None),
                     EchoSample(4, 30.0)]
        r.finalize()
        self.assertEqual(r.received, 3)
        self.assertEqual(r.loss_pct, 25.0)
        self.assertEqual((r.rtt_min_ms, r.rtt_avg_ms, r.rtt_max_ms), (10.0, 20.0, 30.0))
        self.assertEqual(r.jitter_ms, 10.0)
        self.assertAlmostEqual(r.rtt_mdev_ms, 8.165, places=3)

    def test_tndp_metric_mapping(self):
        rep = ProbeReport(target="x")
        rep.target_ping = PingResult(target="x", sent=10)
        rep.target_ping.samples = [EchoSample(i, 12.6) for i in range(9)] + [EchoSample(9, None)]
        rep.target_ping.finalize()
        rep.pmtud = PmtuResult(target="x", mode="hdrincl", pmtu=1400)
        self.assertEqual(rep.tndp_metrics(), {0x10: 13, 0x11: 10, 0x12: 1400})


class RouteTableTests(unittest.TestCase):
    def test_blackhole_default_detected(self):
        import tempfile
        text = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                "*\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n"
                "eth0\t00000000\t0101120A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
                "eth0\t0001120A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n")
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write(text)
        try:
            routes = read_default_routes(fh.name)
        finally:
            os.unlink(fh.name)
        self.assertEqual(routes[0]["type"], "blackhole")
        self.assertEqual(routes[1], {"iface": "eth0", "gateway": "10.18.1.1",
                                     "metric": 100, "type": "gateway"})


if __name__ == "__main__":
    unittest.main()
