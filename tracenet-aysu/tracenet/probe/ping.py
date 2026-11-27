"""Raw-socket ICMP Echo prober (a ping built from scratch, RFC 792).

Flow per probe:
    1. build an ICMP Echo Request (type 8) with our identifier/sequence,
       a timestamped "TRACENET" payload and an RFC 1071 checksum;
    2. sendto() it on socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) - the kernel
       only prepends the IP header;
    3. read the raw socket (which returns IP header + ICMP) until either
         - an Echo Reply (type 0) from the target with our id/seq arrives, or
         - an ICMP error (type 3 / 11) quoting our Echo Request arrives, or
         - the timeout expires (-> counted as lost).
"""

from __future__ import annotations

import socket
import time
from typing import Optional

from .netutil import (errno_name, new_probe_id, open_raw_socket,
                      recv_icmp_until, resolve_ipv4)
from .packets import (ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ICMP_HEADER_LEN,
                      IPV4_HEADER_LEN, build_icmp_echo_request, build_payload)
from .results import EchoSample, PingResult


class IcmpEchoProber:
    def __init__(self, *, timeout: float = 1.0, interval: float = 0.2,
                 payload_size: int = 56, ttl: Optional[int] = None):
        if payload_size < 16:
            raise ValueError("payload_size must be >= 16 (timestamp + signature)")
        if payload_size > 65507 - ICMP_HEADER_LEN:
            raise ValueError("payload_size too large")
        self.timeout = timeout
        self.interval = interval
        self.payload_size = payload_size
        self.ttl = ttl

    def ping(self, host: str, count: int = 10) -> PingResult:
        target = resolve_ipv4(host)
        result = PingResult(target=target)
        ident = new_probe_id()
        sock = open_raw_socket(socket.IPPROTO_ICMP)
        if self.ttl:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, self.ttl)
        try:
            for seq in range(1, count + 1):
                sample = self._probe_once(sock, target, ident, seq, result)
                result.samples.append(sample)
                if seq != count and self.interval > 0:
                    time.sleep(self.interval)
        finally:
            sock.close()
        return result.finalize()

    def _probe_once(self, sock: socket.socket, target: str, ident: int, seq: int,
                    result: PingResult) -> EchoSample:
        packet = build_icmp_echo_request(ident, seq, build_payload(self.payload_size, time.time()))
        sent_at = time.perf_counter()
        try:
            sock.sendto(packet, (target, 0))
        except OSError as exc:
            # e.g. EINVAL for a blackhole route, ENETUNREACH without a route,
            # EHOSTUNREACH when ARP for the next hop failed.
            result.sent += 1
            name = errno_name(exc)
            result.send_errors.append(name)
            return EchoSample(sequence=seq, rtt_ms=None, error="send failed: %s" % name)
        result.sent += 1

        def ours(pkt, _now) -> bool:
            m = pkt.icmp
            if not m.checksum_valid:
                return False
            if m.type == ICMP_ECHO_REPLY:
                return pkt.ip.src == target and m.identifier == ident
            q = m.quoted()
            return (q is not None and q.ip.dst == target and q.icmp_type == ICMP_ECHO_REQUEST
                    and q.icmp_id_seq is not None and q.icmp_id_seq[0] == ident
                    and q.icmp_id_seq[1] == seq)

        deadline = sent_at + self.timeout
        for pkt, now in recv_icmp_until(sock, deadline, ours):
            m = pkt.icmp
            if m.type == ICMP_ECHO_REPLY:
                if m.sequence == seq:
                    return EchoSample(sequence=seq, rtt_ms=round((now - sent_at) * 1000.0, 3),
                                      reply_ttl=pkt.ip.ttl)
                if m.sequence < seq:            # late reply to an earlier probe
                    result.late_replies += 1
                continue
            err = "%s from %s" % (m.describe(), pkt.ip.src)
            result.icmp_errors.append(err)
            return EchoSample(sequence=seq, rtt_ms=None, error=err)
        return EchoSample(sequence=seq, rtt_ms=None, error="timeout")


def ping(host: str, count: int = 10, **kwargs) -> PingResult:
    return IcmpEchoProber(**kwargs).ping(host, count)


# Size of one probe on the wire, handy for docs/tests
def echo_datagram_size(payload_size: int) -> int:
    return IPV4_HEADER_LEN + ICMP_HEADER_LEN + payload_size
