#!/usr/bin/env python3
"""Offline validation of TraceNet .pcap captures (proposal section 5.3).

Complements manual inspection in Wireshark by checking, for every packet:
  * IPv4 header checksum, ICMP checksum, UDP checksum (pseudo-header);
  * which packets are TraceNet probes ("TRACENET" signature in the payload)
    and whether their padding pattern is intact;
  * DF flag + total length of PMTUD probes;
  * ICMP Type 3 Code 4 messages and the Next-Hop MTU they carry;
  * Echo Request/Reply pairing (RTT measured from capture timestamps);
  * TTL of traceroute probes and who answered with Time Exceeded.

Usage:  python3 tools/pcap_check.py captures/*.pcap
Exit status is 1 if any TraceNet-generated packet has a bad checksum.
Pure Python - reads classic libpcap files (tcpdump -w default).
"""

from __future__ import annotations

import os
import struct
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from tracenet.probe.packets import (IPPROTO_ICMP, IPPROTO_UDP,  # noqa: E402
                                    PAYLOAD_SIGNATURE, checksum_ok,
                                    parse_icmp, parse_ipv4_header,
                                    udp_checksum_ok)

LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_SLL, LINKTYPE_SLL2 = 1, 101, 113, 276


def read_pcap(path):
    with open(path, "rb") as fh:
        gh = fh.read(24)
        if len(gh) < 24:
            raise ValueError("file too short")
        magic = gh[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        elif magic == b"\x0a\x0d\x0d\x0a":
            raise ValueError("pcapng is not supported - save as 'Wireshark/tcpdump - pcap'")
        else:
            raise ValueError("not a pcap file")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(endian + "I", gh[20:24])[0] & 0x0FFFFFFF
        while True:
            rh = fh.read(16)
            if len(rh) < 16:
                return
            sec, frac, incl, _orig = struct.unpack(endian + "IIII", rh)
            data = fh.read(incl)
            yield sec + frac / (1e9 if nano else 1e6), linktype, data


def ipv4_from_frame(linktype, frame):
    if linktype == LINKTYPE_ETHERNET:
        off, etype = 12, struct.unpack("!H", frame[12:14])[0]
        while etype == 0x8100:                       # VLAN tag
            off += 4
            etype = struct.unpack("!H", frame[off:off + 2])[0]
        return frame[off + 2:] if etype == 0x0800 else None
    if linktype in (LINKTYPE_RAW, 12, 14):
        return frame if frame[:1] and frame[0] >> 4 == 4 else None
    if linktype == LINKTYPE_SLL:
        return frame[16:] if struct.unpack("!H", frame[14:16])[0] == 0x0800 else None
    if linktype == LINKTYPE_SLL2:
        return frame[20:] if struct.unpack("!H", frame[0:2])[0] == 0x0800 else None
    return None


def padding_ok(payload: bytes) -> bool:
    pad = payload[16:]
    return all(b == (i & 0xFF) for i, b in enumerate(pad))


def analyse(path):
    stats = Counter()
    icmp_types = Counter()
    frag_needed = []
    df_probe_sizes = Counter()
    ttl_probes = Counter()
    time_exceeded_from = defaultdict(set)
    echo_req = {}
    rtts = []
    bad = []

    for idx, (ts, lt, frame) in enumerate(read_pcap(path), 1):
        raw = ipv4_from_frame(lt, frame)
        if raw is None:
            continue
        try:
            ip = parse_ipv4_header(raw)
        except ValueError:
            continue
        stats["ipv4"] += 1
        hdr = raw[:ip.header_length]
        body = raw[ip.header_length:ip.total_length]
        ours = PAYLOAD_SIGNATURE in body
        if ours:
            stats["tracenet_packets"] += 1
        if not checksum_ok(hdr):
            stats["bad_ip_checksum"] += 1
            if ours:
                bad.append("#%d IPv4 header checksum" % idx)

        if ip.protocol == IPPROTO_ICMP and len(body) >= 8:
            m = parse_icmp(body)
            icmp_types[(m.type, m.code)] += 1
            if not m.checksum_valid:
                stats["bad_icmp_checksum"] += 1
                if ours:
                    bad.append("#%d ICMP checksum (type %d)" % (idx, m.type))
            if m.type in (0, 8) and ours:
                payload = m.body
                if payload[8:16] == PAYLOAD_SIGNATURE and not padding_ok(payload):
                    bad.append("#%d payload padding corrupted" % idx)
                    stats["bad_padding"] += 1
            if m.type == 8:
                echo_req[(ip.src, ip.dst, m.identifier, m.sequence)] = ts
                if ip.dont_fragment and ip.total_length > 576:
                    df_probe_sizes[ip.total_length] += 1
            elif m.type == 0:
                t0 = echo_req.pop((ip.dst, ip.src, m.identifier, m.sequence), None)
                if t0 is not None:
                    rtts.append((ts - t0) * 1000.0)
            elif m.is_frag_needed:
                q = m.quoted()
                frag_needed.append((ip.src, m.next_hop_mtu, q.ip.total_length if q else None,
                                    q.ip.dont_fragment if q else None))
            elif m.type == 11:
                time_exceeded_from[ip.ttl].add(ip.src)
                q = m.quoted()
                if q:
                    time_exceeded_from[("probe-to", q.ip.dst)].add(ip.src)

        elif ip.protocol == IPPROTO_UDP and len(body) >= 8:
            stats["udp"] += 1
            if not udp_checksum_ok(ip.src, ip.dst, body):
                stats["bad_udp_checksum"] += 1
                if ours:
                    bad.append("#%d UDP checksum" % idx)
            if ours:
                ttl_probes[ip.ttl] += 1

    return stats, icmp_types, frag_needed, df_probe_sizes, ttl_probes, time_exceeded_from, rtts, bad


def report(path) -> bool:
    (stats, icmp_types, frag, df_sizes, ttl_probes, te_from, rtts, bad) = analyse(path)
    print("=" * 70)
    print(path)
    print("  IPv4 packets: %d   TraceNet probes/replies: %d   UDP: %d" %
          (stats["ipv4"], stats["tracenet_packets"], stats["udp"]))
    if icmp_types:
        print("  ICMP type/code counts: " +
              ", ".join("%d/%d x%d" % (t, c, n) for (t, c), n in sorted(icmp_types.items())))
    if rtts:
        print("  Echo pairs matched: %d   RTT min/avg/max = %.3f / %.3f / %.3f ms" %
              (len(rtts), min(rtts), sum(rtts) / len(rtts), max(rtts)))
    if df_sizes:
        print("  DF-set Echo probes by total length: " +
              ", ".join("%d B x%d" % kv for kv in sorted(df_sizes.items(), reverse=True)))
    for src, mtu, qlen, qdf in frag:
        print("  ICMP 3/4 Frag Needed from %s: next-hop MTU %s (quoted datagram %s B, DF=%s)" %
              (src, mtu, qlen, qdf))
    if ttl_probes:
        print("  UDP traceroute probes by TTL: " +
              ", ".join("ttl %d x%d" % kv for kv in sorted(ttl_probes.items())))
    routers = sorted({r for k, v in te_from.items() if isinstance(k, tuple) for r in v})
    if routers:
        print("  Time Exceeded sent by: " + ", ".join(routers))
    checks = ("bad_ip_checksum", "bad_icmp_checksum", "bad_udp_checksum", "bad_padding")
    print("  Checksum/padding errors: " +
          (", ".join("%s=%d" % (c, stats[c]) for c in checks if stats[c]) or "none"))
    for b in bad[:10]:
        print("    !! " + b)
    return not bad


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    ok = True
    for path in argv:
        try:
            ok &= report(path)
        except (OSError, ValueError) as exc:
            print("%s: %s" % (path, exc))
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
