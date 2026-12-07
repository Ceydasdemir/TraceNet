"""Unit tests for the Raw Socket Probe Engine - packet layer and results.

Module owner: Aysu Temizer (22297815).

Everything here is pure Python: no raw socket is opened and no root
privileges are needed, so the tests run on Linux, macOS and Windows:

    python3 -m unittest tests.test_probe_packets
"""

import os
import socket
import struct
import tempfile
import unittest

from tracenet.probe import packets as P
from tracenet.probe.netutil import read_default_routes
from tracenet.probe.results import (EchoSample, Hop, HopProbe, PingResult,
                                    PmtuResult, ProbeReport,
                                    TracerouteResult, TLV_DISCOVERED_PMTU,
                                    TLV_ICMP_RTT, TLV_PACKET_LOSS)


# ----------------------------------------------------------------------
# helpers that build what a router / the target would send back
# ----------------------------------------------------------------------
def icmp_message(icmp_type, code, rest, body):
    """ICMP header (with a correct checksum) + body."""
    hdr = struct.pack("!BBH", icmp_type, code, 0) + rest
    csum = P.internet_checksum(hdr + body)
    return struct.pack("!BBH", icmp_type, code, csum) + rest + body


def wrap_ip(src, dst, icmp, ttl=64):
    """What a SOCK_RAW/IPPROTO_ICMP socket returns: IPv4 header + ICMP."""
    return P.build_ipv4_header(src=src, dst=dst, payload_length=len(icmp),
                               protocol=P.IPPROTO_ICMP, ttl=ttl) + icmp


class TestChecksum(unittest.TestCase):

    def test_rfc1071_example(self):
        # RFC 1071 section 3 example: words 0001 f203 f4f5 f6f7
        # one's-complement sum = 0xddf2, checksum = ~0xddf2 = 0x220d
        data = bytes.fromhex("0001f203f4f5f6f7")
        self.assertEqual(P.internet_checksum(data), 0x220D)

    def test_buffer_with_checksum_sums_to_zero(self):
        pkt = P.build_icmp_echo_request(0x1234, 7, P.build_payload(56))
        self.assertTrue(P.checksum_ok(pkt))

    def test_odd_length_is_padded(self):
        self.assertEqual(P.internet_checksum(b"\x01"),
                         P.internet_checksum(b"\x01\x00"))

    def test_corrupted_packet_detected(self):
        pkt = bytearray(P.build_icmp_echo_request(1, 1, P.build_payload(32)))
        pkt[-1] ^= 0xFF
        self.assertFalse(P.checksum_ok(bytes(pkt)))


class TestPayload(unittest.TestCase):

    def test_layout_timestamp_signature_padding(self):
        payload = P.build_payload(40, timestamp=1234.5)
        self.assertEqual(len(payload), 40)
        self.assertEqual(payload[8:16], b"TRACENET")
        self.assertEqual(payload[16:], bytes(range(24)))
        self.assertEqual(P.payload_timestamp(payload), 1234.5)

    def test_short_payload_is_truncated(self):
        self.assertEqual(len(P.build_payload(10)), 10)
        self.assertIsNone(P.payload_timestamp(P.build_payload(10)))

    def test_negative_size_rejected(self):
        with self.assertRaises(ValueError):
            P.build_payload(-1)


class TestIPv4Header(unittest.TestCase):

    def test_round_trip_with_df(self):
        hdr = P.build_ipv4_header(src="10.0.0.1", dst="8.8.8.8",
                                  payload_length=1480, protocol=P.IPPROTO_ICMP,
                                  ttl=64, identification=0xBEEF,
                                  dont_fragment=True)
        self.assertEqual(len(hdr), 20)
        self.assertTrue(P.checksum_ok(hdr))
        ip = P.parse_ipv4_header(hdr)
        self.assertEqual(ip.version, 4)
        self.assertEqual(ip.header_length, 20)
        self.assertEqual(ip.total_length, 1500)          # PMTUD probe size
        self.assertEqual(ip.identification, 0xBEEF)
        self.assertTrue(ip.dont_fragment)
        self.assertEqual(ip.fragment_offset, 0)
        self.assertEqual((ip.src, ip.dst, ip.ttl), ("10.0.0.1", "8.8.8.8", 64))

    def test_df_flag_off(self):
        hdr = P.build_ipv4_header(src="10.0.0.1", dst="10.0.0.2",
                                  payload_length=8, protocol=P.IPPROTO_UDP)
        self.assertFalse(P.parse_ipv4_header(hdr).dont_fragment)

    def test_df_is_bit_0x4000(self):
        hdr = P.build_ipv4_header(src="1.1.1.1", dst="2.2.2.2", payload_length=0,
                                  protocol=1, dont_fragment=True)
        self.assertEqual(struct.unpack("!H", hdr[6:8])[0], 0x4000)

    def test_oversized_datagram_rejected(self):
        with self.assertRaises(ValueError):
            P.build_ipv4_header(src="1.1.1.1", dst="2.2.2.2",
                                payload_length=65516, protocol=1)

    def test_invalid_headers_rejected(self):
        with self.assertRaises(ValueError):
            P.parse_ipv4_header(b"\x45" * 10)              # too short
        bad_version = b"\x65" + bytes(19)
        with self.assertRaises(ValueError):
            P.parse_ipv4_header(bad_version)
        bad_ihl = b"\x44" + bytes(19)
        with self.assertRaises(ValueError):
            P.parse_ipv4_header(bad_ihl)


class TestIcmp(unittest.TestCase):

    def test_echo_request_fields(self):
        payload = P.build_payload(56, 1.0)
        pkt = P.build_icmp_echo_request(0xABCD, 0x0102, payload)
        self.assertEqual(len(pkt), 8 + 56)
        m = P.parse_icmp(pkt)
        self.assertEqual((m.type, m.code), (8, 0))
        self.assertEqual((m.identifier, m.sequence), (0xABCD, 0x0102))
        self.assertTrue(m.checksum_valid)
        self.assertFalse(m.is_error)
        self.assertIsNone(m.quoted())
        self.assertEqual(m.body, payload)

    def test_identifier_and_sequence_wrap_to_16_bits(self):
        m = P.parse_icmp(P.build_icmp_echo_request(0x1FFFF, 0x10001, b""))
        self.assertEqual((m.identifier, m.sequence), (0xFFFF, 0x0001))

    def test_frag_needed_next_hop_mtu_and_quote(self):
        """ICMP Type 3 Code 4 exactly as seen in 05_mtu.pcap."""
        probe = P.build_icmp_echo_request(0x4242, 5, P.build_payload(1472))
        probe_ip = P.build_ipv4_header(src="10.99.1.1", dst="10.99.2.2",
                                       payload_length=len(probe),
                                       protocol=P.IPPROTO_ICMP,
                                       dont_fragment=True)
        quoted = probe_ip + probe[:8]               # IP header + 8 bytes
        rest = struct.pack("!HH", 0, 1400)          # unused, Next-Hop MTU
        raw = wrap_ip("10.99.1.2", "10.99.1.1",
                      icmp_message(3, 4, rest, quoted))

        pkt = P.parse_received_icmp(raw)
        self.assertEqual(pkt.ip.src, "10.99.1.2")
        m = pkt.icmp
        self.assertTrue(m.checksum_valid)
        self.assertTrue(m.is_error)
        self.assertTrue(m.is_frag_needed)
        self.assertEqual(m.next_hop_mtu, 1400)
        self.assertEqual(m.describe(),
                         "Destination Unreachable / Fragmentation Needed and DF Set")
        q = m.quoted()
        self.assertEqual(q.ip.total_length, 1500)
        self.assertTrue(q.ip.dont_fragment)
        self.assertEqual(q.ip.dst, "10.99.2.2")
        self.assertEqual(q.icmp_type, P.ICMP_ECHO_REQUEST)
        self.assertEqual(q.icmp_id_seq, (0x4242, 5))
        self.assertIsNone(q.udp_ports)

    def test_next_hop_mtu_only_for_type3_code4(self):
        m = P.parse_icmp(icmp_message(3, 3, struct.pack("!HH", 0, 1400), b""))
        self.assertIsNone(m.next_hop_mtu)

    def test_time_exceeded_quotes_udp_ports(self):
        udp = P.build_udp_datagram(src="192.168.1.36", dst="8.8.8.8",
                                   src_port=50000, dst_port=33440,
                                   payload=P.build_payload(32))
        ip = P.build_ipv4_header(src="192.168.1.36", dst="8.8.8.8",
                                 payload_length=len(udp), protocol=P.IPPROTO_UDP,
                                 ttl=1)
        raw = wrap_ip("192.168.1.1", "192.168.1.36",
                      icmp_message(11, 0, bytes(4), ip + udp[:8]))
        m = P.parse_received_icmp(raw).icmp
        self.assertEqual(m.describe(), "Time Exceeded")
        q = m.quoted()
        self.assertEqual(q.udp_ports, (50000, 33440))
        self.assertIsNone(q.icmp_type)

    def test_received_non_icmp_rejected(self):
        ip = P.build_ipv4_header(src="1.1.1.1", dst="2.2.2.2",
                                 payload_length=8, protocol=P.IPPROTO_UDP)
        with self.assertRaises(ValueError):
            P.parse_received_icmp(ip + bytes(8))

    def test_short_icmp_rejected(self):
        with self.assertRaises(ValueError):
            P.parse_icmp(b"\x00\x00\x00")


class TestUdp(unittest.TestCase):

    def test_checksum_with_pseudo_header(self):
        seg = P.build_udp_datagram(src="10.0.0.1", dst="10.0.0.2", src_port=1234,
                                   dst_port=33434, payload=b"TRACENET")
        self.assertEqual(struct.unpack("!HHH", seg[:6]), (1234, 33434, 16))
        self.assertTrue(P.udp_checksum_ok("10.0.0.1", "10.0.0.2", seg))
        # the pseudo-header binds the checksum to the addresses
        self.assertFalse(P.udp_checksum_ok("10.0.0.9", "10.0.0.2", seg))

    def test_zero_checksum_means_unused(self):
        seg = struct.pack("!HHHH", 1, 2, 8, 0)
        self.assertTrue(P.udp_checksum_ok("1.1.1.1", "2.2.2.2", seg))


class TestPlateaus(unittest.TestCase):

    def test_rfc1191_plateau_table(self):
        self.assertEqual(P.next_lower_plateau(1500), 1492)
        self.assertEqual(P.next_lower_plateau(1492), 1006)
        self.assertEqual(P.next_lower_plateau(576), 508)
        self.assertEqual(P.next_lower_plateau(68), P.IPV4_MIN_MTU)


# ----------------------------------------------------------------------
# results.py
# ----------------------------------------------------------------------
class TestPingResult(unittest.TestCase):

    def test_statistics(self):
        r = PingResult(target="8.8.8.8", sent=5)
        for seq, rtt in enumerate([10.0, 20.0, None, 30.0, 20.0], 1):
            r.samples.append(EchoSample(sequence=seq, rtt_ms=rtt,
                                        reply_ttl=117 if rtt else None))
        r.finalize()
        self.assertEqual(r.received, 4)
        self.assertEqual(r.loss_pct, 20.0)
        self.assertTrue(r.reachable)
        self.assertEqual((r.rtt_min_ms, r.rtt_avg_ms, r.rtt_max_ms),
                         (10.0, 20.0, 30.0))
        self.assertEqual(r.rtt_mdev_ms, 7.071)            # population std-dev
        self.assertEqual(r.jitter_ms, 10.0)               # mean |diff|: 10,10,10
        self.assertEqual(r.reply_ttl, 117)

    def test_all_lost(self):
        r = PingResult(target="8.8.8.8", sent=3)
        r.samples = [EchoSample(i, None, error="timeout") for i in (1, 2, 3)]
        r.finalize()
        self.assertFalse(r.reachable)
        self.assertEqual(r.loss_pct, 100.0)
        self.assertIsNone(r.rtt_avg_ms)
        self.assertTrue(r.to_dict()["reachable"] is False)

    def test_nothing_sent(self):
        self.assertEqual(PingResult(target="x").finalize().loss_pct, 100.0)


class TestTracerouteResult(unittest.TestCase):

    def test_hops(self):
        h1 = Hop(ttl=1, probes=[HopProbe("192.168.1.1", 1.0, "time-exceeded"),
                                HopProbe("192.168.1.1", 3.0, "time-exceeded"),
                                HopProbe(None, None)])
        h2 = Hop(ttl=2, probes=[HopProbe("8.8.8.8", 20.0, "port-unreachable")])
        self.assertEqual(h1.responders, ["192.168.1.1"])
        self.assertEqual(h1.loss_pct, 33.33)
        self.assertEqual(h1.avg_rtt_ms, 2.0)
        t = TracerouteResult(target="8.8.8.8", mode="udp", reached=True,
                             stop_reason="destination", hops=[h1, h2])
        self.assertEqual(t.hop_count, 2)
        self.assertEqual(t.last_responding_hop, {"ttl": 2, "address": "8.8.8.8"})
        self.assertEqual(t.to_dict()["hops"][0]["loss_pct"], 33.33)

    def test_not_reached(self):
        t = TracerouteResult(target="8.8.8.8", mode="udp",
                             hops=[Hop(ttl=1, probes=[HopProbe(None, None)])])
        self.assertIsNone(t.hop_count)
        self.assertIsNone(t.last_responding_hop)


class TestProbeReport(unittest.TestCase):

    def _report(self):
        rep = ProbeReport(target="8.8.8.8", gateway="192.168.1.1")
        rep.default_routes = [{"iface": "enp0s1", "gateway": "192.168.1.1",
                               "metric": 100, "type": "gateway"}]
        g = PingResult(target="192.168.1.1", sent=1)
        g.samples = [EchoSample(1, 2.0)]
        rep.gateway_ping = g.finalize()
        t = PingResult(target="8.8.8.8", sent=10)
        t.samples = [EchoSample(i, 34.4 if i != 3 else None) for i in range(1, 11)]
        rep.target_ping = t.finalize()
        rep.pmtud = PmtuResult(target="8.8.8.8", mode="hdrincl", pmtu=1492,
                               method="icmp-frag-needed")
        return rep

    def test_tndp_metric_values(self):
        self.assertEqual(self._report().tndp_metrics(),
                         {TLV_ICMP_RTT: 34, TLV_PACKET_LOSS: 10,
                          TLV_DISCOVERED_PMTU: 1492})

    def test_unmeasured_metrics_are_absent(self):
        self.assertEqual(ProbeReport(target="x").tndp_metrics(), {})

    def test_blackhole_default_route(self):
        rep = self._report()
        self.assertFalse(rep.default_route_blackholed)
        rep.default_routes.insert(0, {"iface": "*", "gateway": None,
                                      "metric": 0, "type": "blackhole"})
        self.assertTrue(rep.default_route_blackholed)
        self.assertTrue(rep.to_dict()["default_route_blackholed"])

    def test_to_dict_feeds_integration_layer(self):
        """Contract test: ProbeReport.to_dict() is what main_linux.py gives
        to integration.collector.convert_probe_report()."""
        from integration.collector import convert_probe_report
        metrics = convert_probe_report(self._report().to_dict())
        self.assertEqual(metrics, {
            "gateway_reachable": True,
            "internet_reachable": True,
            "packet_loss_percent": 10.0,
            "rtt_ms": 34.4,
            "path_mtu": 1492,
        })
        # the object itself is accepted as well
        self.assertEqual(convert_probe_report(self._report()), metrics)


# ----------------------------------------------------------------------
# /proc/net/route parsing (gateway detection, blackhole default route)
# ----------------------------------------------------------------------
PROC_ROUTE = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "enp0s1\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    "enp0s1\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
)
BLACKHOLE_LINE = "*\t00000000\t00000000\t0201\t0\t0\t0\t00000000\t0\t0\t0\n"


class TestDefaultRoutes(unittest.TestCase):

    def _read(self, text):
        fd, path = tempfile.mkstemp()
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(text)
            return read_default_routes(path)
        finally:
            os.remove(path)

    def test_gateway_route(self):
        self.assertEqual(self._read(PROC_ROUTE), [
            {"iface": "enp0s1", "gateway": "192.168.1.1", "metric": 100,
             "type": "gateway"}])

    def test_blackhole_route_sorted_first(self):
        """`ip route add blackhole default metric 0` (Gateway Outage test)."""
        routes = self._read(PROC_ROUTE + BLACKHOLE_LINE)
        self.assertEqual([r["type"] for r in routes], ["blackhole", "gateway"])
        self.assertIsNone(routes[0]["gateway"])

    def test_missing_file(self):
        self.assertEqual(read_default_routes("/nonexistent/route"), [])


if __name__ == "__main__":
    unittest.main()
