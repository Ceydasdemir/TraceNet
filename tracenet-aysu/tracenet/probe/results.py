"""Result objects produced by the probe engine.

These objects are the hand-off point to the rest of TraceNet:
  * ``to_dict()`` gives a JSON-friendly view (CLI ``--json`` output, logs);
  * ``ProbeReport.tndp_metrics()`` gives the raw metric values keyed by the
    TLV type codes defined in the proposal (section 4.2).  Turning them into
    TLV bytes / TNDP headers is done by the TNDP serialization module, and the
    root-cause decision by the diagnostic engine - both outside this module.
"""

from __future__ import annotations

import math
import time
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

# TLV metric identifiers from proposal section 4.2
TLV_ICMP_RTT = 0x10
TLV_PACKET_LOSS = 0x11
TLV_DISCOVERED_PMTU = 0x12


@dataclass
class EchoSample:
    sequence: int
    rtt_ms: Optional[float]          # None = lost
    reply_ttl: Optional[int] = None
    error: Optional[str] = None      # e.g. "Destination Unreachable / Host Unreachable from 10.0.0.1"


@dataclass
class PingResult:
    target: str
    sent: int = 0
    received: int = 0
    late_replies: int = 0              # replies that arrived after their timeout
    rtt_min_ms: Optional[float] = None
    rtt_avg_ms: Optional[float] = None
    rtt_max_ms: Optional[float] = None
    rtt_mdev_ms: Optional[float] = None      # standard deviation (like iputils ping)
    jitter_ms: Optional[float] = None        # mean |RTT(i) - RTT(i-1)|
    loss_pct: float = 100.0
    reply_ttl: Optional[int] = None
    icmp_errors: List[str] = field(default_factory=list)
    send_errors: List[str] = field(default_factory=list)   # errno names, e.g. EINVAL
    samples: List[EchoSample] = field(default_factory=list)

    @property
    def reachable(self) -> bool:
        return self.received > 0

    def finalize(self) -> "PingResult":
        rtts = [s.rtt_ms for s in self.samples if s.rtt_ms is not None]
        self.received = len(rtts)
        self.loss_pct = round(100.0 * (self.sent - self.received) / self.sent, 2) if self.sent else 100.0
        if rtts:
            avg = sum(rtts) / len(rtts)
            self.rtt_min_ms = round(min(rtts), 3)
            self.rtt_max_ms = round(max(rtts), 3)
            self.rtt_avg_ms = round(avg, 3)
            self.rtt_mdev_ms = round(math.sqrt(sum((r - avg) ** 2 for r in rtts) / len(rtts)), 3)
            diffs = [abs(b - a) for a, b in zip(rtts, rtts[1:])]
            self.jitter_ms = round(sum(diffs) / len(diffs), 3) if diffs else 0.0
            ttls = [s.reply_ttl for s in self.samples if s.reply_ttl is not None]
            self.reply_ttl = ttls[-1] if ttls else None
        return self

    def to_dict(self) -> Dict:
        d = asdict(self)
        d["reachable"] = self.reachable
        return d


@dataclass
class HopProbe:
    responder: Optional[str]
    rtt_ms: Optional[float]
    icmp: Optional[str] = None       # "time-exceeded", "port-unreachable", "echo-reply", "!H", ...


@dataclass
class Hop:
    ttl: int
    probes: List[HopProbe] = field(default_factory=list)

    @property
    def responders(self) -> List[str]:
        seen: List[str] = []
        for p in self.probes:
            if p.responder and p.responder not in seen:
                seen.append(p.responder)
        return seen

    @property
    def loss_pct(self) -> float:
        if not self.probes:
            return 100.0
        lost = sum(1 for p in self.probes if p.rtt_ms is None)
        return round(100.0 * lost / len(self.probes), 2)

    @property
    def avg_rtt_ms(self) -> Optional[float]:
        rtts = [p.rtt_ms for p in self.probes if p.rtt_ms is not None]
        return round(sum(rtts) / len(rtts), 3) if rtts else None

    def to_dict(self) -> Dict:
        return {"ttl": self.ttl, "responders": self.responders,
                "avg_rtt_ms": self.avg_rtt_ms, "loss_pct": self.loss_pct,
                "probes": [asdict(p) for p in self.probes]}


@dataclass
class TracerouteResult:
    target: str
    mode: str                         # "udp" or "icmp"
    reached: bool = False
    stop_reason: str = ""             # "destination", "max-hops", "unreachable !H", ...
    hops: List[Hop] = field(default_factory=list)
    send_errors: List[str] = field(default_factory=list)

    @property
    def hop_count(self) -> Optional[int]:
        return self.hops[-1].ttl if self.reached and self.hops else None

    @property
    def last_responding_hop(self) -> Optional[Dict]:
        for hop in reversed(self.hops):
            if hop.responders:
                return {"ttl": hop.ttl, "address": hop.responders[0]}
        return None

    def to_dict(self) -> Dict:
        return {"target": self.target, "mode": self.mode, "reached": self.reached,
                "stop_reason": self.stop_reason, "hop_count": self.hop_count,
                "last_responding_hop": self.last_responding_hop,
                "send_errors": self.send_errors,
                "hops": [h.to_dict() for h in self.hops]}


@dataclass
class PmtuStep:
    size: int                         # total IPv4 datagram size that was probed
    outcome: str                      # "ok", "frag-needed", "timeout", "local-too-big", "error"
    detail: str = ""
    reporter: Optional[str] = None    # router that sent ICMP Type 3 Code 4
    next_hop_mtu: Optional[int] = None


@dataclass
class PmtuResult:
    target: str
    mode: str                         # "hdrincl" (own IP header, DF bit) or "sockopt" (IP_MTU_DISCOVER)
    pmtu: Optional[int] = None
    method: str = ""                  # "no-bottleneck", "icmp-frag-needed", "probe-search", "failed"
    interface: Optional[str] = None
    interface_mtu: Optional[int] = None
    bottleneck_router: Optional[str] = None
    icmp_black_hole_suspected: bool = False
    steps: List[PmtuStep] = field(default_factory=list)

    @property
    def max_icmp_payload(self) -> Optional[int]:
        """Largest ping payload that fits (PMTU - 20 IP - 8 ICMP)."""
        return self.pmtu - 28 if self.pmtu else None

    def to_dict(self) -> Dict:
        d = asdict(self)
        d["max_icmp_payload"] = self.max_icmp_payload
        return d


@dataclass
class ProbeReport:
    target: str
    started_at: float = field(default_factory=time.time)
    duration_s: float = 0.0
    default_routes: List[Dict] = field(default_factory=list)
    gateway: Optional[str] = None
    gateway_ping: Optional[PingResult] = None
    target_ping: Optional[PingResult] = None
    traceroute: Optional[TracerouteResult] = None
    pmtud: Optional[PmtuResult] = None
    errors: List[str] = field(default_factory=list)

    @property
    def default_route_blackholed(self) -> bool:
        return bool(self.default_routes) and self.default_routes[0]["type"] == "blackhole"

    def tndp_metrics(self) -> Dict[int, int]:
        """Metric values for RESP_METRIC_REPORT, keyed by TLV type.

        0x10 ICMP RTT        -> 4-byte unsigned int, milliseconds (rounded)
        0x11 Packet Loss %   -> integer percent 0..100
        0x12 Discovered PMTU -> 2-byte unsigned int, bytes
        (0x13 DNS latency is produced by the DNS module.)
        Metrics that could not be measured are simply absent.
        """
        out: Dict[int, int] = {}
        ping = self.target_ping
        if ping is not None:
            if ping.rtt_avg_ms is not None:
                out[TLV_ICMP_RTT] = int(round(ping.rtt_avg_ms))
            if ping.sent:
                out[TLV_PACKET_LOSS] = int(round(ping.loss_pct))
        if self.pmtud is not None and self.pmtud.pmtu:
            out[TLV_DISCOVERED_PMTU] = self.pmtud.pmtu
        return out

    def to_dict(self) -> Dict:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "duration_s": round(self.duration_s, 3),
            "default_routes": self.default_routes,
            "default_route_blackholed": self.default_route_blackholed,
            "gateway": self.gateway,
            "gateway_ping": self.gateway_ping.to_dict() if self.gateway_ping else None,
            "target_ping": self.target_ping.to_dict() if self.target_ping else None,
            "traceroute": self.traceroute.to_dict() if self.traceroute else None,
            "pmtud": self.pmtud.to_dict() if self.pmtud else None,
            "tndp_metrics": {"0x%02X" % k: v for k, v in self.tndp_metrics().items()},
            "errors": self.errors,
        }
