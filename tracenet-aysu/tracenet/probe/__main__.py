"""Command line front-end for the probe engine.

    sudo python3 -m tracenet.probe ping   8.8.8.8 -c 10
    sudo python3 -m tracenet.probe trace  8.8.8.8 [--icmp]
    sudo python3 -m tracenet.probe pmtud  8.8.8.8 [--mode sockopt]
    sudo python3 -m tracenet.probe report 8.8.8.8 [--json]

Add --json to any command for machine-readable output.
"""

from __future__ import annotations

import argparse
import json
import sys

from .engine import ProbeEngine
from .netutil import ProbeError, ProbePrivilegeError
from .ping import IcmpEchoProber
from .pmtud import PathMtuDiscovery
from .traceroute import Traceroute


def _fmt(v, unit=" ms"):
    return "-" if v is None else "%.3f%s" % (v, unit)


def print_ping(r) -> None:
    print("PING %s (raw ICMP Echo)" % r.target)
    for s in r.samples:
        if s.rtt_ms is not None:
            print("  seq=%-3d ttl=%-3s rtt=%s" % (s.sequence, s.reply_ttl, _fmt(s.rtt_ms)))
        else:
            print("  seq=%-3d %s" % (s.sequence, s.error))
    print("--- %s: %d sent, %d received, %.1f%% loss, %d late" %
          (r.target, r.sent, r.received, r.loss_pct, r.late_replies))
    if r.received:
        print("rtt min/avg/max/mdev = %.3f/%.3f/%.3f/%.3f ms, jitter %.3f ms" %
              (r.rtt_min_ms, r.rtt_avg_ms, r.rtt_max_ms, r.rtt_mdev_ms, r.jitter_ms))


def print_trace(r) -> None:
    print("TRACEROUTE to %s (%s mode)" % (r.target, r.mode.upper()))
    for hop in r.hops:
        cells = []
        last = None
        for p in hop.probes:
            if p.rtt_ms is None:
                cells.append(p.icmp if p.icmp and p.icmp.startswith("send-error") else "*")
                continue
            if p.responder != last:
                cells.append(p.responder)
                last = p.responder
            note = " " + p.icmp if p.icmp and p.icmp.startswith("!") else ""
            cells.append("%.3f ms%s" % (p.rtt_ms, note))
        print("%3d  %s" % (hop.ttl, "  ".join(cells)))
    print("--- stop: %s, reached=%s" % (r.stop_reason, r.reached))


def print_pmtud(r) -> None:
    print("PMTUD to %s (mode=%s, egress %s MTU %s)" % (r.target, r.mode, r.interface, r.interface_mtu))
    for i, s in enumerate(r.steps, 1):
        who = " from %s" % s.reporter if s.reporter else ""
        print("  %2d. size %-5d -> %-13s %s%s" % (i, s.size, s.outcome, s.detail, who))
    if r.pmtu:
        print("--- Path MTU = %d bytes (method: %s, max ICMP payload %d)%s" %
              (r.pmtu, r.method, r.max_icmp_payload,
               ", ICMP black hole suspected" if r.icmp_black_hole_suspected else ""))
        if r.bottleneck_router:
            print("    bottleneck reported by %s" % r.bottleneck_router)
    else:
        print("--- Path MTU could not be determined")


def print_report(rep) -> None:
    print("=== TraceNet probe report for %s (%.1f s) ===" % (rep.target, rep.duration_s))
    for route in rep.default_routes:
        if route["type"] == "gateway":
            print("default route: via %s dev %s metric %d" % (route["gateway"], route["iface"], route["metric"]))
        else:
            print("default route: %s (dev %s) metric %d" % (route["type"].upper(), route["iface"], route["metric"]))
    if not rep.default_routes:
        print("default route: NONE")
    if rep.gateway_ping:
        g = rep.gateway_ping
        print("\n[gateway %s] loss %.1f%%, avg rtt %s" % (g.target, g.loss_pct, _fmt(g.rtt_avg_ms)))
    if rep.target_ping:
        print()
        print_ping(rep.target_ping)
    if rep.traceroute:
        print()
        print_trace(rep.traceroute)
    if rep.pmtud:
        print()
        print_pmtud(rep.pmtud)
    print("\nTNDP metric values: %s" %
          ({"0x%02X" % k: v for k, v in rep.tndp_metrics().items()} or "none"))
    for e in rep.errors:
        print("error: %s" % e)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m tracenet.probe",
                                 description="TraceNet raw socket probe engine")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("target")
        p.add_argument("-W", "--timeout", type=float, default=1.0, help="per-probe timeout (s)")
        p.add_argument("--json", action="store_true", help="print JSON instead of text")
        p.add_argument("--json-out", metavar="FILE", help="also save the JSON result to FILE")

    p = sub.add_parser("ping", help="raw ICMP echo probing")
    common(p)
    p.add_argument("-c", "--count", type=int, default=10)
    p.add_argument("-i", "--interval", type=float, default=0.2)
    p.add_argument("-s", "--size", type=int, default=56, help="ICMP payload bytes")
    p.add_argument("-t", "--ttl", type=int, default=None)

    p = sub.add_parser("trace", help="raw UDP / ICMP traceroute")
    common(p)
    p.add_argument("--icmp", action="store_true", help="use ICMP Echo instead of UDP")
    p.add_argument("-m", "--max-hops", type=int, default=30)
    p.add_argument("-q", "--queries", type=int, default=3, help="probes per hop")
    p.add_argument("-p", "--port", type=int, default=33434, help="base UDP port")

    p = sub.add_parser("pmtud", help="path MTU discovery")
    common(p)
    p.add_argument("--mode", choices=("hdrincl", "sockopt"), default="hdrincl")
    p.add_argument("--start-mtu", type=int, default=None)
    p.add_argument("--retries", type=int, default=2)

    p = sub.add_parser("report", help="gateway ping + ping + traceroute + PMTUD")
    common(p)
    p.add_argument("-c", "--count", type=int, default=10)
    p.add_argument("--gateway", default=None, help="override detected default gateway")
    p.add_argument("--icmp", action="store_true", help="ICMP traceroute")
    p.add_argument("--no-trace", action="store_true")
    p.add_argument("--no-pmtud", action="store_true")

    a = ap.parse_args(argv)
    try:
        if a.cmd == "ping":
            res = IcmpEchoProber(timeout=a.timeout, interval=a.interval,
                                 payload_size=a.size, ttl=a.ttl).ping(a.target, a.count)
            printer = print_ping
        elif a.cmd == "trace":
            res = Traceroute(mode="icmp" if a.icmp else "udp", max_hops=a.max_hops,
                             probes_per_hop=a.queries, timeout=a.timeout,
                             base_port=a.port).trace(a.target)
            printer = print_trace
        elif a.cmd == "pmtud":
            res = PathMtuDiscovery(mode=a.mode, start_mtu=a.start_mtu, timeout=a.timeout,
                                   retries=a.retries).discover(a.target)
            printer = print_pmtud
        else:
            res = ProbeEngine(ping_count=a.count, timeout=a.timeout,
                              trace_mode="icmp" if a.icmp else "udp",
                              run_traceroute=not a.no_trace,
                              run_pmtud=not a.no_pmtud).collect(a.target, gateway=a.gateway)
            printer = print_report
    except ProbePrivilegeError as exc:
        print("ERR_PROBE_FAILED (privileges): %s" % exc, file=sys.stderr)
        return 2
    except ProbeError as exc:
        print("ERR_PROBE_FAILED: %s" % exc, file=sys.stderr)
        return 1

    if a.json_out:
        with open(a.json_out, "w") as fh:
            json.dump(res.to_dict(), fh, indent=2)
    if a.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        printer(res)
    return 0


if __name__ == "__main__":
    sys.exit(main())
