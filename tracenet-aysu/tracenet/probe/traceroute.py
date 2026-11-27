"""Raw-socket traceroute (UDP and ICMP modes).

UDP mode (default, classic Van Jacobson traceroute):
    * the probe is built completely by hand - IPv4 header (TTL, ID, protocol
      17) + UDP header with pseudo-header checksum + "TRACENET" payload - and
      sent on socket(AF_INET, SOCK_RAW, IPPROTO_RAW), which implies IP_HDRINCL;
    * every probe uses a different destination port (33434, 33435, ...), so
      the port found in the datagram quoted inside the ICMP error tells us
      exactly which probe the error belongs to;
    * routers answer with ICMP Time Exceeded (type 11) when the TTL hits 0,
      the destination answers with Port Unreachable (type 3, code 3).

ICMP mode: Echo Requests with an increasing IP_TTL, the destination answers
with an Echo Reply.  Useful when UDP to high ports is filtered.

Replies are always read from a socket(AF_INET, SOCK_RAW, IPPROTO_ICMP).
"""

from __future__ import annotations

import random
import socket
import time
from typing import Dict, Optional, Tuple

from .netutil import (errno_name, new_probe_id, open_raw_socket,
                      recv_icmp_until, resolve_ipv4, source_address_for)
from .packets import (ICMP_DEST_UNREACH, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST,
                      ICMP_TIME_EXCEEDED, IPPROTO_UDP, UDP_HEADER_LEN,
                      UNREACH_ANNOTATION, UNREACH_PORT, build_icmp_echo_request,
                      build_ipv4_header, build_payload, build_udp_datagram)
from .results import Hop, HopProbe, TracerouteResult

IPPROTO_RAW = getattr(socket, "IPPROTO_RAW", 255)


class Traceroute:
    def __init__(self, *, mode: str = "udp", max_hops: int = 30, probes_per_hop: int = 3,
                 timeout: float = 1.0, base_port: int = 33434, payload_size: int = 32,
                 stop_after_silent: int = 6, first_ttl: int = 1):
        if mode not in ("udp", "icmp"):
            raise ValueError("mode must be 'udp' or 'icmp'")
        if payload_size < 16:
            raise ValueError("payload_size must be >= 16")
        self.mode = mode
        self.max_hops = max_hops
        self.probes_per_hop = probes_per_hop
        self.timeout = timeout
        self.base_port = base_port
        self.payload_size = payload_size
        self.stop_after_silent = stop_after_silent
        self.first_ttl = first_ttl

    # ------------------------------------------------------------------
    def trace(self, host: str) -> TracerouteResult:
        target = resolve_ipv4(host)
        result = TracerouteResult(target=target, mode=self.mode)
        src_ip = None
        if self.mode == "udp":
            try:
                src_ip = source_address_for(target)     # needed for the UDP checksum
            except OSError as exc:                       # e.g. EINVAL: blackhole route
                result.send_errors.append(errno_name(exc))
                result.stop_reason = "send-error " + errno_name(exc)
                return result
        recv_sock = open_raw_socket(socket.IPPROTO_ICMP)
        send_sock = open_raw_socket(IPPROTO_RAW) if self.mode == "udp" else recv_sock
        ident = new_probe_id()
        src_port = random.randint(49152, 65000) if self.mode == "udp" else None
        probe_no = 0
        silent = 0
        try:
            for ttl in range(self.first_ttl, self.max_hops + 1):
                hop = Hop(ttl=ttl)
                outstanding: Dict[int, Tuple[int, float]] = {}   # key -> (index in hop, send time)
                for i in range(self.probes_per_hop):
                    key = self.base_port + probe_no if self.mode == "udp" else probe_no & 0xFFFF
                    probe_no += 1
                    hop.probes.append(HopProbe(responder=None, rtt_ms=None))
                    try:
                        if self.mode == "udp":
                            self._send_udp(send_sock, target, src_ip, src_port, key, ttl)
                        else:
                            self._send_icmp(send_sock, target, ident, key, ttl)
                    except OSError as exc:
                        hop.probes[i].icmp = "send-error " + errno_name(exc)
                        result.send_errors.append(errno_name(exc))
                        continue
                    outstanding[key] = (i, time.perf_counter())

                stop = self._collect(recv_sock, target, ident, src_port, hop, outstanding)
                result.hops.append(hop)

                if all(p.icmp and p.icmp.startswith("send-error") for p in hop.probes):
                    result.stop_reason = "send-error " + hop.probes[0].icmp.split()[-1]
                    break
                if stop == "destination":
                    result.reached = True
                    result.stop_reason = "destination"
                    break
                if stop:
                    result.stop_reason = "unreachable " + stop
                    break
                silent = silent + 1 if not hop.responders else 0
                if self.stop_after_silent and silent >= self.stop_after_silent:
                    result.stop_reason = "%d silent hops" % silent
                    break
            else:
                result.stop_reason = "max-hops"
        finally:
            recv_sock.close()
            if send_sock is not recv_sock:
                send_sock.close()
        return result

    # ------------------------------------------------------------------
    def _send_udp(self, sock, target, src_ip, src_port, dst_port, ttl) -> None:
        payload = build_payload(self.payload_size, time.time())
        udp = build_udp_datagram(src=src_ip, dst=target, src_port=src_port,
                                 dst_port=dst_port, payload=payload)
        ip = build_ipv4_header(src=src_ip, dst=target, payload_length=len(udp),
                               protocol=IPPROTO_UDP, ttl=ttl,
                               identification=dst_port)
        sock.sendto(ip + udp, (target, 0))

    def _send_icmp(self, sock, target, ident, seq, ttl) -> None:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        sock.sendto(build_icmp_echo_request(ident, seq, build_payload(self.payload_size, time.time())),
                    (target, 0))

    def _match_key(self, pkt, target, ident, src_port) -> Optional[int]:
        """Return the probe key an ICMP packet answers, or None if not ours."""
        m = pkt.icmp
        if not m.checksum_valid:
            return None
        if self.mode == "icmp" and m.type == ICMP_ECHO_REPLY:
            return m.sequence if pkt.ip.src == target and m.identifier == ident else None
        q = m.quoted()
        if q is None or q.ip.dst != target:
            return None
        if self.mode == "udp":
            ports = q.udp_ports if q.ip.protocol == IPPROTO_UDP else None
            return ports[1] if ports and ports[0] == src_port else None
        if q.icmp_type == ICMP_ECHO_REQUEST and q.icmp_id_seq and q.icmp_id_seq[0] == ident:
            return q.icmp_id_seq[1]
        return None

    def _collect(self, sock, target, ident, src_port, hop: Hop,
                 outstanding: Dict[int, Tuple[int, float]]) -> Optional[str]:
        """Wait for answers to this hop's probes.  Returns "destination", an
        unreachable annotation such as "!H", or None."""
        if not outstanding:
            return None
        stop: Optional[str] = None
        deadline = max(t for _, t in outstanding.values()) + self.timeout

        def accept(pkt, _now):
            return self._match_key(pkt, target, ident, src_port) in outstanding

        for pkt, now in recv_icmp_until(sock, deadline, accept):
            key = self._match_key(pkt, target, ident, src_port)
            idx, sent_at = outstanding.pop(key)
            m = pkt.icmp
            probe = hop.probes[idx]
            probe.responder = pkt.ip.src
            probe.rtt_ms = round((now - sent_at) * 1000.0, 3)
            if m.type == ICMP_TIME_EXCEEDED:
                probe.icmp = "time-exceeded"
            elif m.type == ICMP_ECHO_REPLY:
                probe.icmp = "echo-reply"
                stop = "destination"
            elif m.type == ICMP_DEST_UNREACH and m.code == UNREACH_PORT and pkt.ip.src == target:
                probe.icmp = "port-unreachable"
                stop = "destination"
            elif m.type == ICMP_DEST_UNREACH:
                probe.icmp = UNREACH_ANNOTATION.get(m.code, "!<%d>" % m.code)
                stop = stop or probe.icmp
            else:
                probe.icmp = m.describe()
            if not outstanding:
                break
        return stop


def traceroute(host: str, **kwargs) -> TracerouteResult:
    return Traceroute(**kwargs).trace(host)


# minimum on-the-wire size of a UDP probe, for documentation
def udp_probe_size(payload_size: int) -> int:
    return 20 + UDP_HEADER_LEN + payload_size
