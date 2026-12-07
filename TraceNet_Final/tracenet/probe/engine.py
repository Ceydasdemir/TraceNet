"""ProbeEngine: runs the whole probe sequence and returns one ProbeReport.

This is the single entry point the rest of TraceNet calls when a
REQ_DIAGNOSTIC_START arrives:

    report = ProbeEngine().collect("8.8.8.8")
    report.tndp_metrics()   # {0x10: rtt_ms, 0x11: loss_pct, 0x12: pmtu}
    report.to_dict()        # full telemetry (gateway, hops, PMTU steps, errors)

A ProbePrivilegeError is raised before any traffic is sent if raw sockets are
not permitted, so the caller can answer with ERR_PROBE_FAILED (0x0E).
"""

from __future__ import annotations

import time
from typing import Optional

from .netutil import (ProbeError, check_raw_privileges, read_default_routes,
                      resolve_ipv4)
from .ping import IcmpEchoProber
from .pmtud import PathMtuDiscovery
from .results import ProbeReport
from .traceroute import Traceroute


class ProbeEngine:
    def __init__(self, *, ping_count: int = 10, timeout: float = 1.0, interval: float = 0.2,
                 trace_mode: str = "udp", max_hops: int = 30, pmtud_mode: str = "hdrincl",
                 run_gateway_ping: bool = True, run_traceroute: bool = True,
                 run_pmtud: bool = True):
        self.ping_count = ping_count
        self.timeout = timeout
        self.interval = interval
        self.trace_mode = trace_mode
        self.max_hops = max_hops
        self.pmtud_mode = pmtud_mode
        self.run_gateway_ping = run_gateway_ping
        self.run_traceroute = run_traceroute
        self.run_pmtud = run_pmtud

    def collect(self, host: str, gateway: Optional[str] = None) -> ProbeReport:
        check_raw_privileges()                       # raises ProbePrivilegeError
        t0 = time.perf_counter()
        report = ProbeReport(target=host)
        try:
            report.target = resolve_ipv4(host)
        except ProbeError as exc:
            report.errors.append(str(exc))
            report.duration_s = time.perf_counter() - t0
            return report

        report.default_routes = read_default_routes()
        report.gateway = gateway or next(
            (r["gateway"] for r in report.default_routes if r["type"] == "gateway"), None)

        prober = IcmpEchoProber(timeout=self.timeout, interval=self.interval)
        steps = [
            ("gateway_ping", self.run_gateway_ping and report.gateway,
             lambda: prober.ping(report.gateway, max(3, self.ping_count // 2))),
            ("target_ping", True, lambda: prober.ping(report.target, self.ping_count)),
            ("traceroute", self.run_traceroute,
             lambda: Traceroute(mode=self.trace_mode, max_hops=self.max_hops,
                                timeout=self.timeout).trace(report.target)),
            ("pmtud", self.run_pmtud,
             lambda: PathMtuDiscovery(mode=self.pmtud_mode,
                                      timeout=self.timeout).discover(report.target)),
        ]
        for name, enabled, run in steps:
            if not enabled:
                continue
            try:
                setattr(report, name, run())
            except ProbeError as exc:
                report.errors.append("%s: %s" % (name, exc))
            except OSError as exc:
                report.errors.append("%s: %s" % (name, exc))
        report.duration_s = time.perf_counter() - t0
        return report
