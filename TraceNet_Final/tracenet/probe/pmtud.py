"""Deterministic Path MTU Discovery (RFC 1191) with black-hole fallback.

Probe = ICMP Echo Request inflated to an exact IPv4 datagram size with the
Don't Fragment bit set.  Two ways of setting DF are supported:

  mode="hdrincl"  we build the whole IPv4 header ourselves (IP_HDRINCL) and
                  set the DF flag bit in it explicitly;
  mode="sockopt"  the kernel builds the IP header and sets DF because of
                  setsockopt(IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE).

In both modes the socket uses IP_PMTUDISC_PROBE so the kernel's own PMTU
cache (filled by earlier ICMP messages) never silently caps or fragments our
probes - every measurement is taken against the real path.

Algorithm
  1. Start at the egress interface MTU (or --start-mtu), e.g. 1500.
  2. Echo Reply             -> this size fits.
     ICMP Type 3 Code 4     -> the router that could not forward it tells us
                               its Next-Hop MTU (bytes 6-7); retry at exactly
                               that size.  Next-Hop MTU 0 (pre-RFC-1191
                               router) -> fall back to the RFC 1191 plateau
                               table.
     EMSGSIZE from sendto() -> larger than our own interface MTU.
     Timeout (after retries)-> possible "PMTU black hole" (ICMP filtered):
                               confirm the target answers small probes, then
                               binary-search between the largest size that
                               worked and the smallest that did not
                               (RFC 4821 style probing).
  3. Stop when the largest working size is known to be directly below the
     smallest failing one.
"""

from __future__ import annotations

import errno
import random
import socket
import time
from typing import Optional, Tuple

from .netutil import (IP_MTU_DISCOVER, IP_PMTUDISC_PROBE, egress_interface,
                      errno_name, new_probe_id, open_raw_socket,
                      recv_icmp_until, resolve_ipv4, source_address_for)
from .packets import (ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ICMP_HEADER_LEN,
                      IPPROTO_ICMP, IPV4_HEADER_LEN, IPV4_MIN_MTU,
                      build_icmp_echo_request, build_ipv4_header,
                      build_payload, next_lower_plateau)
from .results import PmtuResult, PmtuStep

PROBE_OVERHEAD = IPV4_HEADER_LEN + ICMP_HEADER_LEN       # 28 bytes
MIN_PROBE_SIZE = PROBE_OVERHEAD + 16                     # timestamp + signature


class PathMtuDiscovery:
    def __init__(self, *, mode: str = "hdrincl", start_mtu: Optional[int] = None,
                 timeout: float = 1.0, retries: int = 2, max_steps: int = 40,
                 baseline_size: int = 576):
        if mode not in ("hdrincl", "sockopt"):
            raise ValueError("mode must be 'hdrincl' or 'sockopt'")
        self.mode = mode
        self.start_mtu = start_mtu
        self.timeout = timeout
        self.retries = max(1, retries)
        self.max_steps = max_steps
        self.baseline_size = max(MIN_PROBE_SIZE, baseline_size)

    # ------------------------------------------------------------------
    def discover(self, host: str) -> PmtuResult:
        target = resolve_ipv4(host)
        result = PmtuResult(target=target, mode=self.mode)
        iface = egress_interface(target)
        if iface:
            result.interface, result.interface_mtu = iface
        size = self.start_mtu or result.interface_mtu or 1500
        if result.interface_mtu:
            size = min(size, result.interface_mtu)
        size = max(size, MIN_PROBE_SIZE)

        self._target = target
        self._ident = new_probe_id()
        self._seq = 0
        self._src = None
        if self.mode == "hdrincl":
            try:
                self._src = source_address_for(target)
            except OSError as exc:                       # e.g. EINVAL: blackhole route
                result.steps.append(PmtuStep(size=size, outcome="error",
                                             detail="no route: " + errno_name(exc)))
                result.method = "failed"
                return result
        sock = open_raw_socket(socket.IPPROTO_ICMP, hdrincl=(self.mode == "hdrincl"))
        sock.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE)

        good: Optional[int] = None      # largest size that got an Echo Reply
        bad: Optional[int] = None       # smallest size known not to fit
        used_icmp = False
        searched = False
        try:
            for _ in range(self.max_steps):
                step = self._probe(sock, size)
                result.steps.append(step)

                if step.outcome == "ok":
                    good = size if good is None else max(good, size)
                    if bad is None or bad - good <= 1:
                        break
                    size = (good + bad) // 2

                elif step.outcome == "frag-needed":
                    used_icmp = True
                    result.bottleneck_router = step.reporter
                    bad = size if bad is None else min(bad, size)
                    mtu = step.next_hop_mtu or 0
                    if IPV4_MIN_MTU <= mtu < size:
                        bad = min(bad, mtu + 1)      # router guarantees mtu+1 does not fit
                        size = mtu
                    else:                            # 0 / bogus value -> RFC 1191 plateaus
                        size = next_lower_plateau(size)
                    if good is not None and size <= good:
                        size = (good + bad) // 2
                    if good is not None and bad - good <= 1:
                        break

                elif step.outcome == "local-too-big":
                    bad = size if bad is None else min(bad, size)
                    lower = result.interface_mtu if result.interface_mtu and result.interface_mtu < size else None
                    size = lower or (((good or MIN_PROBE_SIZE) + bad) // 2)
                    if good is not None and bad - good <= 1:
                        break

                elif step.outcome == "timeout":
                    bad = size if bad is None else min(bad, size)
                    if good is None:
                        # Does the target answer at all?  Probe a size every
                        # IPv4 path must carry before suspecting a black hole.
                        base = min(self.baseline_size, size - 1)
                        if base < MIN_PROBE_SIZE:
                            break
                        bstep = self._probe(sock, base)
                        bstep.detail = ("baseline: " + bstep.detail).strip()
                        result.steps.append(bstep)
                        if bstep.outcome != "ok":
                            break
                        good = base
                    result.icmp_black_hole_suspected = True
                    searched = True
                    if bad - good <= 1:
                        break
                    size = (good + bad) // 2

                else:                                # other ICMP error / send error
                    break
        finally:
            sock.close()

        if good is not None and (bad is None or bad - good <= 1):
            result.pmtu = good
            if not used_icmp and not searched and bad is None:
                result.method = "no-bottleneck"
            elif searched:
                result.method = "icmp-frag-needed+probe-search" if used_icmp else "probe-search"
            else:
                result.method = "icmp-frag-needed"
        else:
            result.method = "failed"
        return result

    # ------------------------------------------------------------------
    def _build(self, size: int) -> Tuple[bytes, int]:
        self._seq = (self._seq + 1) & 0xFFFF
        icmp = build_icmp_echo_request(self._ident, self._seq,
                                       build_payload(size - PROBE_OVERHEAD, time.time()))
        if self.mode == "hdrincl":
            ip = build_ipv4_header(src=self._src, dst=self._target, payload_length=len(icmp),
                                   protocol=IPPROTO_ICMP, ttl=64,
                                   identification=random.getrandbits(16),
                                   dont_fragment=True)
            return ip + icmp, self._seq
        return icmp, self._seq

    def _probe(self, sock: socket.socket, size: int) -> PmtuStep:
        """Send one size, retrying on silence (so random loss is not mistaken
        for an MTU problem)."""
        for attempt in range(1, self.retries + 1):
            packet, seq = self._build(size)
            sent_at = time.perf_counter()
            try:
                sock.sendto(packet, (self._target, 0))
            except OSError as exc:
                if exc.errno == errno.EMSGSIZE:
                    return PmtuStep(size=size, outcome="local-too-big",
                                    detail="sendto: EMSGSIZE (exceeds local interface MTU)")
                return PmtuStep(size=size, outcome="error", detail="sendto: " + errno_name(exc))

            target, ident = self._target, self._ident

            def ours(pkt, _now):
                m = pkt.icmp
                if not m.checksum_valid:
                    return False
                if m.type == ICMP_ECHO_REPLY:
                    return pkt.ip.src == target and m.identifier == ident and m.sequence == seq
                q = m.quoted()
                return (q is not None and q.ip.dst == target and q.icmp_type == ICMP_ECHO_REQUEST
                        and q.icmp_id_seq == (ident, seq))

            for pkt, now in recv_icmp_until(sock, sent_at + self.timeout, ours):
                m = pkt.icmp
                rtt = round((now - sent_at) * 1000.0, 3)
                if m.type == ICMP_ECHO_REPLY:
                    return PmtuStep(size=size, outcome="ok", detail="echo reply in %.3f ms" % rtt)
                if m.is_frag_needed:
                    q = m.quoted()
                    return PmtuStep(size=size, outcome="frag-needed", reporter=pkt.ip.src,
                                    next_hop_mtu=m.next_hop_mtu,
                                    detail="ICMP 3/4 next-hop MTU %d (quoted len %d, DF=%s)"
                                    % (m.next_hop_mtu, q.ip.total_length, q.ip.dont_fragment))
                return PmtuStep(size=size, outcome="error", reporter=pkt.ip.src,
                                detail="%s from %s" % (m.describe(), pkt.ip.src))
        return PmtuStep(size=size, outcome="timeout",
                        detail="no answer after %d attempt(s)" % self.retries)


def discover_pmtu(host: str, **kwargs) -> PmtuResult:
    return PathMtuDiscovery(**kwargs).discover(host)
