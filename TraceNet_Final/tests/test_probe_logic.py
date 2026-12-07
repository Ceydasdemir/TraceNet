"""Unit tests for the Raw Socket Probe Engine - ping, traceroute and PMTUD logic.

Module owner: Aysu Temizer (22297815).

The raw sockets are replaced by fakes that answer like a real network
(Echo Reply, Time Exceeded, Port Unreachable, Fragmentation Needed, silence),
so the probing algorithms are tested without root privileges:

    python3 -m unittest tests.test_probe_logic

The PMTUD scenarios reproduce the probe sequences recorded in the Linux VM
fault-injection run (captures 05_mtu and 06_mtu_blackhole).
"""

import errno
import struct
import time
import unittest
from unittest import mock

import importlib

from tracenet.probe import packets as P
from tracenet.probe.netutil import ProbeError, ProbePrivilegeError
from tracenet.probe.results import PingResult, PmtuResult, PmtuStep

# tracenet.probe re-exports functions called ping() and traceroute(), which
# hide the submodules of the same name, so the modules are loaded explicitly.
engine_mod = importlib.import_module("tracenet.probe.engine")
ping_mod = importlib.import_module("tracenet.probe.ping")
pmtud_mod = importlib.import_module("tracenet.probe.pmtud")
trace_mod = importlib.import_module("tracenet.probe.traceroute")

ME = "10.0.0.5"


def icmp_message(icmp_type, code, rest, body):
    hdr = struct.pack("!BBH", icmp_type, code, 0) + rest
    csum = P.internet_checksum(hdr + body)
    return struct.pack("!BBH", icmp_type, code, csum) + rest + body


def received(src, icmp, dst=ME):
    """Parsed packet as recv_icmp_until() would yield it."""
    ip = P.build_ipv4_header(src=src, dst=dst, payload_length=len(icmp),
                             protocol=P.IPPROTO_ICMP)
    return P.parse_received_icmp(ip + icmp)


def echo_reply_for(request):
    """Turn an ICMP Echo Request into the matching Echo Reply."""
    return icmp_message(P.ICMP_ECHO_REPLY, 0, request[4:8], request[8:])


class FakeSocket:
    """Stands in for socket(AF_INET, SOCK_RAW, ...); records what is sent."""

    def __init__(self, send_error=None):
        self.sent = []
        self.send_error = send_error
        self.options = []
        self.closed = False

    def sendto(self, data, addr):
        if self.send_error:
            raise OSError(self.send_error, "fake send error")
        self.sent.append((bytes(data), addr))
        return len(data)

    def setsockopt(self, *args):
        self.options.append(args)

    def close(self):
        self.closed = True


# ======================================================================
# Ping
# ======================================================================
class TestPing(unittest.TestCase):

    def _run(self, count, lost=(), send_error=None, noise=True):
        sock = FakeSocket(send_error)

        def fake_recv(_sock, _deadline, accept):
            request = sock.sent[-1][0]
            target = sock.sent[-1][1][0]
            candidates = []
            if noise:
                # somebody else's ping reply (different identifier) and a
                # reply with a broken checksum must both be ignored
                other = bytearray(echo_reply_for(request))
                other[4] ^= 0xFF
                candidates.append(received(target, bytes(other)))
                broken = bytearray(echo_reply_for(request))
                broken[-1] ^= 0xFF
                candidates.append(received(target, bytes(broken)))
            seq = struct.unpack("!H", request[6:8])[0]
            if seq not in lost:
                candidates.append(received(target, echo_reply_for(request)))
            for pkt in candidates:
                now = time.perf_counter()
                if accept(pkt, now):
                    yield pkt, now

        with mock.patch.object(ping_mod, "open_raw_socket", return_value=sock), \
             mock.patch.object(ping_mod, "recv_icmp_until", fake_recv):
            res = ping_mod.IcmpEchoProber(timeout=0.5, interval=0).ping("8.8.8.8", count)
        return res, sock

    def test_all_replies(self):
        res, sock = self._run(5)
        self.assertEqual((res.sent, res.received, res.loss_pct), (5, 5, 0.0))
        self.assertTrue(res.reachable)
        self.assertTrue(sock.closed)
        # every request: valid checksum, increasing sequence, same identifier
        ids = set()
        for i, (pkt, addr) in enumerate(sock.sent, 1):
            m = P.parse_icmp(pkt)
            self.assertEqual(addr, ("8.8.8.8", 0))
            self.assertEqual(m.type, P.ICMP_ECHO_REQUEST)
            self.assertTrue(m.checksum_valid)
            self.assertEqual(m.sequence, i)
            self.assertEqual(m.body[8:16], b"TRACENET")
            ids.add(m.identifier)
        self.assertEqual(len(ids), 1)

    def test_ten_percent_loss(self):
        res, _ = self._run(10, lost={3})
        self.assertEqual((res.sent, res.received, res.loss_pct), (10, 9, 10.0))
        self.assertEqual(res.samples[2].error, "timeout")

    def test_send_error_blackhole_route(self):
        """sendto() fails with EINVAL on a blackhole default route."""
        res, _ = self._run(3, send_error=errno.EINVAL)
        self.assertEqual((res.sent, res.received, res.loss_pct), (3, 0, 100.0))
        self.assertEqual(res.send_errors, ["EINVAL"] * 3)
        self.assertFalse(res.reachable)

    def test_icmp_error_quoting_our_request(self):
        sock = FakeSocket()

        def fake_recv(_sock, _deadline, accept):
            request = sock.sent[-1][0]
            ip = P.build_ipv4_header(src=ME, dst="8.8.8.8",
                                     payload_length=len(request),
                                     protocol=P.IPPROTO_ICMP)
            unreachable = icmp_message(3, 1, bytes(4), ip + request[:8])
            pkt = received("192.168.1.1", unreachable)
            if accept(pkt, 0.0):
                yield pkt, time.perf_counter()

        with mock.patch.object(ping_mod, "open_raw_socket", return_value=sock), \
             mock.patch.object(ping_mod, "recv_icmp_until", fake_recv):
            res = ping_mod.IcmpEchoProber(timeout=0.5, interval=0).ping("8.8.8.8", 2)
        self.assertEqual(res.loss_pct, 100.0)
        self.assertEqual(res.icmp_errors[0],
                         "Destination Unreachable / Host Unreachable from 192.168.1.1")

    def test_payload_size_validation(self):
        with self.assertRaises(ValueError):
            ping_mod.IcmpEchoProber(payload_size=8)


# ======================================================================
# Traceroute
# ======================================================================
class FakePath:
    """Answers traceroute probes like a path of ``hops`` routers.

    TTL < hops  -> ICMP Time Exceeded from 10.0.<ttl>.1
    TTL >= hops -> destination answers (Port Unreachable / Echo Reply)
    Routers listed in ``silent`` never answer.
    """

    def __init__(self, target, hops, silent=()):
        self.target, self.hops, self.silent = target, hops, set(silent)
        self.socks = []
        self.answered = 0

    def open_raw_socket(self, protocol, hdrincl=False):
        sock = FakeSocket()
        sock.protocol = protocol
        self.socks.append(sock)
        return sock

    def _sender(self):
        return self.socks[-1]

    def recv(self, _sock, _deadline, accept):
        sender = self._sender()
        while self.answered < len(sender.sent):
            data, _ = sender.sent[self.answered]
            self.answered += 1
            pkt = self._answer(data, sender)
            if pkt is None:
                continue
            now = time.perf_counter()
            if accept(pkt, now):
                yield pkt, now

    def _answer(self, data, sender):
        if sender.protocol == socket_ICMP:               # ICMP mode
            ttl = [o for o in sender.options if o[1] == trace_mod.socket.IP_TTL][-1][2]
            ip = P.build_ipv4_header(src=ME, dst=self.target, payload_length=len(data),
                                     protocol=P.IPPROTO_ICMP, ttl=ttl)
            original = ip + data
            if ttl >= self.hops:
                return received(self.target, echo_reply_for(data))
        else:                                            # UDP mode, own IP header
            ttl = P.parse_ipv4_header(data).ttl
            original = data
            if ttl >= self.hops:
                return received(self.target, icmp_message(3, 3, bytes(4), original[:28]))
        if ttl in self.silent:
            return None
        return received("10.0.%d.1" % ttl, icmp_message(11, 0, bytes(4), original[:28]))


socket_ICMP = trace_mod.socket.IPPROTO_ICMP


class TestTraceroute(unittest.TestCase):

    def _trace(self, path, **kwargs):
        with mock.patch.object(trace_mod, "open_raw_socket", path.open_raw_socket), \
             mock.patch.object(trace_mod, "recv_icmp_until", path.recv), \
             mock.patch.object(trace_mod, "source_address_for", return_value=ME):
            return trace_mod.Traceroute(timeout=0.2, **kwargs).trace(path.target)

    def test_udp_reaches_destination(self):
        path = FakePath("8.8.8.8", hops=4)
        res = self._trace(path)
        self.assertTrue(res.reached)
        self.assertEqual(res.stop_reason, "destination")
        self.assertEqual(res.hop_count, 4)
        self.assertEqual([h.responders for h in res.hops],
                         [["10.0.1.1"], ["10.0.2.1"], ["10.0.3.1"], ["8.8.8.8"]])
        self.assertEqual(res.hops[0].probes[0].icmp, "time-exceeded")
        self.assertEqual(res.hops[-1].probes[0].icmp, "port-unreachable")
        # hand-built UDP probes: TTL ladder, ports 33434+, valid checksums
        sent = [d for d, _ in path.socks[1].sent]
        self.assertEqual(len(sent), 12)
        for i, datagram in enumerate(sent):
            ip = P.parse_ipv4_header(datagram)
            self.assertTrue(P.checksum_ok(datagram[:20]))
            self.assertEqual(ip.ttl, i // 3 + 1)
            self.assertEqual(ip.protocol, P.IPPROTO_UDP)
            udp = datagram[20:]
            self.assertEqual(struct.unpack("!H", udp[2:4])[0], 33434 + i)
            self.assertTrue(P.udp_checksum_ok(ME, "8.8.8.8", udp))

    def test_silent_router_shown_as_star(self):
        res = self._trace(FakePath("8.8.8.8", hops=4, silent={2}))
        self.assertTrue(res.reached)
        self.assertEqual(res.hops[1].responders, [])
        self.assertEqual(res.hops[1].loss_pct, 100.0)

    def test_stops_after_silent_hops(self):
        res = self._trace(FakePath("8.8.8.8", hops=99, silent=range(1, 99)),
                          stop_after_silent=3)
        self.assertFalse(res.reached)
        self.assertEqual(res.stop_reason, "3 silent hops")
        self.assertEqual(len(res.hops), 3)

    def test_max_hops(self):
        res = self._trace(FakePath("8.8.8.8", hops=40), max_hops=5)
        self.assertEqual(res.stop_reason, "max-hops")
        self.assertIsNone(res.hop_count)

    def test_icmp_mode(self):
        res = self._trace(FakePath("1.1.1.1", hops=3), mode="icmp")
        self.assertTrue(res.reached)
        self.assertEqual(res.hops[-1].probes[0].icmp, "echo-reply")

    def test_no_route(self):
        with mock.patch.object(trace_mod, "source_address_for",
                               side_effect=OSError(errno.EINVAL, "Invalid argument")):
            res = trace_mod.Traceroute().trace("8.8.8.8")
        self.assertFalse(res.reached)
        self.assertEqual(res.stop_reason, "send-error EINVAL")

    def test_foreign_icmp_is_not_matched(self):
        tr = trace_mod.Traceroute()
        udp = P.build_udp_datagram(src=ME, dst="8.8.8.8", src_port=50000,
                                   dst_port=33434, payload=b"x" * 16)
        ip = P.build_ipv4_header(src=ME, dst="8.8.8.8", payload_length=len(udp),
                                 protocol=P.IPPROTO_UDP, ttl=1)
        pkt = received("10.0.1.1", icmp_message(11, 0, bytes(4), ip + udp[:8]))
        self.assertEqual(tr._match_key(pkt, "8.8.8.8", 1, 50000), 33434)
        self.assertIsNone(tr._match_key(pkt, "8.8.8.8", 1, 50001))   # other src port
        self.assertIsNone(tr._match_key(pkt, "1.1.1.1", 1, 50000))   # other target


# ======================================================================
# Path MTU Discovery
# ======================================================================
class SimulatedPmtud(pmtud_mod.PathMtuDiscovery):
    """PathMtuDiscovery whose _probe() asks a simulated path instead of the
    network; the search algorithm in discover() is the real one."""

    def __init__(self, path_mtu, icmp_mode="frag-needed", next_hop_mtu=None,
                 reachable=True, local_mtu=None, **kwargs):
        super().__init__(**kwargs)
        self.path_mtu = path_mtu
        self.icmp_mode = icmp_mode            # "frag-needed" or "blackhole"
        self.next_hop_mtu = path_mtu if next_hop_mtu is None else next_hop_mtu
        self.reachable = reachable
        self.local_mtu = local_mtu
        self.sizes = []

    def _probe(self, sock, size):
        self.sizes.append(size)
        if self.local_mtu and size > self.local_mtu:
            return PmtuStep(size=size, outcome="local-too-big", detail="EMSGSIZE")
        if not self.reachable:
            return PmtuStep(size=size, outcome="timeout")
        if size <= self.path_mtu:
            return PmtuStep(size=size, outcome="ok")
        if self.icmp_mode == "blackhole":
            return PmtuStep(size=size, outcome="timeout")
        return PmtuStep(size=size, outcome="frag-needed", reporter="10.99.1.2",
                        next_hop_mtu=self.next_hop_mtu)


class TestPmtud(unittest.TestCase):

    def _discover(self, sim, iface_mtu=1500):
        iface = ("tn-h", iface_mtu) if iface_mtu else None
        with mock.patch.object(pmtud_mod, "egress_interface", return_value=iface), \
             mock.patch.object(pmtud_mod, "source_address_for", return_value=ME), \
             mock.patch.object(pmtud_mod, "open_raw_socket", return_value=FakeSocket()):
            return sim.discover("10.99.2.2")

    def test_no_bottleneck(self):
        sim = SimulatedPmtud(1500)
        res = self._discover(sim)
        self.assertEqual((res.pmtu, res.method), (1500, "no-bottleneck"))
        self.assertEqual(sim.sizes, [1500])
        self.assertEqual(res.max_icmp_payload, 1472)

    def test_frag_needed_1400(self):
        """Same steps as captures 05_mtu: 1500 -> ICMP 3/4 (1400) -> 1400 ok."""
        sim = SimulatedPmtud(1400)
        res = self._discover(sim)
        self.assertEqual(sim.sizes, [1500, 1400])
        self.assertEqual((res.pmtu, res.method), (1400, "icmp-frag-needed"))
        self.assertEqual(res.bottleneck_router, "10.99.1.2")
        self.assertFalse(res.icmp_black_hole_suspected)

    def test_pppoe_1492(self):
        """Baseline run in the VM: the home router reported Next-Hop MTU 1492."""
        res = self._discover(SimulatedPmtud(1492))
        self.assertEqual(res.pmtu, 1492)

    def test_legacy_router_next_hop_mtu_zero(self):
        """Pre-RFC 1191 router (MTU field 0): RFC 1191 plateau table, then search."""
        sim = SimulatedPmtud(1400, next_hop_mtu=0)
        res = self._discover(sim)
        self.assertEqual(res.pmtu, 1400)
        self.assertEqual(sim.sizes[:3], [1500, 1492, 1006])

    def test_icmp_black_hole(self):
        """Same steps as captures 06_mtu_blackhole (ICMP 3/4 dropped)."""
        sim = SimulatedPmtud(1400, icmp_mode="blackhole")
        res = self._discover(sim)
        self.assertEqual(sim.sizes, [1500, 576, 1038, 1269, 1384, 1442,
                                     1413, 1398, 1405, 1401, 1399, 1400])
        self.assertEqual((res.pmtu, res.method), (1400, "probe-search"))
        self.assertTrue(res.icmp_black_hole_suspected)

    def test_target_unreachable(self):
        res = self._discover(SimulatedPmtud(1500, reachable=False))
        self.assertIsNone(res.pmtu)
        self.assertEqual(res.method, "failed")

    def test_local_interface_limit(self):
        sim = SimulatedPmtud(9000, local_mtu=1500, start_mtu=9000)
        res = self._discover(sim, iface_mtu=None)
        self.assertEqual(res.pmtu, 1500)

    def test_start_capped_by_interface_mtu(self):
        sim = SimulatedPmtud(1400)
        self._discover(sim, iface_mtu=1450)
        self.assertEqual(sim.sizes[0], 1450)

    def test_no_route(self):
        with mock.patch.object(pmtud_mod, "egress_interface", return_value=None), \
             mock.patch.object(pmtud_mod, "source_address_for",
                               side_effect=OSError(errno.EINVAL, "Invalid argument")):
            res = pmtud_mod.PathMtuDiscovery().discover("8.8.8.8")
        self.assertEqual(res.method, "failed")
        self.assertEqual(res.steps[0].detail, "no route: EINVAL")

    def test_probe_sets_df_bit(self):
        """hdrincl mode: the hand-built IPv4 header carries DF and the exact size."""
        p = pmtud_mod.PathMtuDiscovery(mode="hdrincl")
        p._target, p._ident, p._seq, p._src = "10.99.2.2", 0x1111, 0, ME
        datagram, seq = p._build(1400)
        ip = P.parse_ipv4_header(datagram)
        self.assertEqual(len(datagram), 1400)
        self.assertEqual(ip.total_length, 1400)
        self.assertTrue(ip.dont_fragment)
        self.assertTrue(P.parse_icmp(datagram[20:]).checksum_valid)
        self.assertEqual(seq, 1)

    def test_invalid_mode(self):
        with self.assertRaises(ValueError):
            pmtud_mod.PathMtuDiscovery(mode="bogus")


# ======================================================================
# ProbeEngine
# ======================================================================
class TestProbeEngine(unittest.TestCase):

    def test_privilege_error_before_any_traffic(self):
        with mock.patch.object(engine_mod, "check_raw_privileges",
                               side_effect=ProbePrivilegeError("need root")):
            with self.assertRaises(ProbePrivilegeError):
                engine_mod.ProbeEngine().collect("8.8.8.8")

    def test_failed_step_is_recorded_and_others_still_run(self):
        ok = PingResult(target="8.8.8.8", sent=1)
        ok.received = 1
        with mock.patch.object(engine_mod, "check_raw_privileges"), \
             mock.patch.object(engine_mod, "read_default_routes", return_value=[
                 {"iface": "eth0", "gateway": "192.168.1.1", "metric": 100,
                  "type": "gateway"}]), \
             mock.patch.object(engine_mod.IcmpEchoProber, "ping", return_value=ok), \
             mock.patch.object(engine_mod.Traceroute, "trace",
                               side_effect=OSError(errno.ENETUNREACH, "Network is unreachable")), \
             mock.patch.object(engine_mod.PathMtuDiscovery, "discover",
                               return_value=PmtuResult(target="8.8.8.8", mode="hdrincl",
                                                       pmtu=1500)):
            rep = engine_mod.ProbeEngine().collect("8.8.8.8")
        self.assertEqual(rep.gateway, "192.168.1.1")
        self.assertIs(rep.gateway_ping, ok)
        self.assertIs(rep.target_ping, ok)
        self.assertIsNone(rep.traceroute)
        self.assertEqual(rep.pmtud.pmtu, 1500)
        self.assertEqual(len(rep.errors), 1)
        self.assertTrue(rep.errors[0].startswith("traceroute:"))

    def test_unresolvable_target(self):
        with mock.patch.object(engine_mod, "check_raw_privileges"), \
             mock.patch.object(engine_mod, "resolve_ipv4",
                               side_effect=ProbeError("cannot resolve 'nohost'")):
            rep = engine_mod.ProbeEngine().collect("nohost")
        self.assertEqual(rep.errors, ["cannot resolve 'nohost'"])
        self.assertIsNone(rep.target_ping)


if __name__ == "__main__":
    unittest.main()
