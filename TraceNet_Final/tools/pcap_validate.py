#!/usr/bin/env python3
"""TraceNet .pcap validator (no external deps).

Parses the tcpdump captures recorded by fault_tests.sh (-i any -> LINUX_SLL2,
linktype 276; LINUX_SLL 113 and Ethernet 1 are also handled) and checks the
fields described in Section 5.3 of the proposal:

  * IPv4 header checksum, ICMP checksum, UDP checksum of every TraceNet packet
  * ICMP Echo Request/Reply: identifier/sequence matching, TTL, payload
    signature ("TRACENET" + 0x00,0x01.. padding), RTT from capture timestamps
  * UDP traceroute: TTL ladder, destination ports 33434+, ICMP Time Exceeded
    and Port Unreachable responses quoting our probes
  * PMTUD: DF bit + total length of probes, ICMP Type 3 Code 4 Next-Hop MTU
  * DNS: RFC 1035 header / question format, query-response ID matching
"""

import json
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

SIGNATURE = b"TRACENET"


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def read_pcap(path):
    raw = Path(path).read_bytes()
    magic = raw[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        e = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        e = ">"
    else:
        raise ValueError("not a classic pcap: %s" % path)
    linktype = struct.unpack(e + "I", raw[20:24])[0]
    off = 24
    while off + 16 <= len(raw):
        ts_s, ts_us, incl, orig = struct.unpack(e + "IIII", raw[off:off + 16])
        off += 16
        frame = raw[off:off + incl]
        off += incl
        ts = ts_s + ts_us / 1e6
        if linktype == 276:          # LINUX_SLL2
            proto = struct.unpack("!H", frame[0:2])[0]
            ifindex = struct.unpack("!I", frame[4:8])[0]
            pkttype = frame[10]
            ip = frame[20:]
        elif linktype == 113:        # LINUX_SLL
            pkttype = struct.unpack("!H", frame[0:2])[0]
            proto = struct.unpack("!H", frame[14:16])[0]
            ifindex = None
            ip = frame[16:]
        elif linktype == 1:          # Ethernet
            proto = struct.unpack("!H", frame[12:14])[0]
            pkttype, ifindex = None, None
            ip = frame[14:]
        else:
            raise ValueError("unsupported linktype %d" % linktype)
        if proto != 0x0800 or len(ip) < 20:
            continue
        yield ts, ifindex, pkttype, ip


def parse_ip(ip: bytes):
    vihl, tos, tot, ident, flfr, ttl, proto, chk = struct.unpack("!BBHHHBBH", ip[:12])
    ihl = (vihl & 0xF) * 4
    return {
        "ihl": ihl, "total_length": tot, "id": ident,
        "df": bool(flfr & 0x4000), "mf": bool(flfr & 0x2000),
        "ttl": ttl, "proto": proto,
        "src": ".".join(map(str, ip[12:16])), "dst": ".".join(map(str, ip[16:20])),
        "hdr_ok": csum(ip[:ihl]) == 0,
        "payload": ip[ihl:tot] if tot <= len(ip) else ip[ihl:],
        "truncated": tot > len(ip),
    }


def udp_ok(iph, udp):
    if len(udp) < 8:
        return None
    if struct.unpack("!H", udp[6:8])[0] == 0:
        return True  # checksum not used
    pseudo = bytes(map(int, iph["src"].split("."))) + bytes(map(int, iph["dst"].split("."))) \
        + struct.pack("!BBH", 0, 17, len(udp))
    return csum(pseudo + udp) == 0


def parse_dns(b: bytes):
    if len(b) < 12:
        return None
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", b[:12])
    off, labels = 12, []
    try:
        while True:
            ln = b[off]
            if ln == 0:
                off += 1
                break
            if ln & 0xC0:
                labels.append("<ptr>")
                off += 2
                break
            labels.append(b[off + 1:off + 1 + ln].decode("ascii", "replace"))
            off += 1 + ln
        qtype, qclass = struct.unpack("!HH", b[off:off + 4])
    except (IndexError, struct.error):
        return {"id": qid, "malformed": True}
    return {
        "id": qid, "qr": bool(flags & 0x8000), "opcode": (flags >> 11) & 0xF,
        "rd": bool(flags & 0x0100), "rcode": flags & 0xF,
        "qdcount": qd, "ancount": an, "nscount": ns, "arcount": ar,
        "qname": ".".join(labels), "qtype": qtype, "qclass": qclass,
        "malformed": False,
    }


def analyse(path):
    pkts = list(read_pcap(path))
    seen = set()
    r = {
        "file": Path(path).name, "frames": len(pkts),
        "ip_hdr_checksum": Counter(), "icmp_checksum": Counter(), "udp_checksum": Counter(),
        "echo_req": 0, "echo_rep": 0, "echo_matched": 0, "echo_rtts_ms": [],
        "echo_payload_signature_ok": 0, "echo_payload_padding_ok": 0, "echo_ttls": Counter(),
        "echo_df": Counter(),
        "trace_probes": 0, "trace_ttls": Counter(), "trace_ports": [],
        "time_exceeded": 0, "time_exceeded_quotes_probe": 0, "port_unreach": 0,
        "time_exceeded_hops": {},
        "frag_needed": [], "pmtud_probe_sizes": [], "pmtud_probes_df": Counter(),
        "dns_queries": 0, "dns_responses": 0, "dns_matched": 0, "dns_samples": [],
        "dns_format_ok": 0, "dns_unanswered": 0,
        "other_icmp": Counter(),
    }
    echo_out = {}
    dns_out = {}
    trace_ports_by_ttl = {}
    for ts, ifindex, pkttype, ipb in pkts:
        iph = parse_ip(ipb)
        # the same packet can appear on two interfaces with -i any (e.g. veth);
        # count each (src,dst,id,len,proto) once
        key = (bytes(ipb[:iph["total_length"]]), round(ts, 3))
        if key in seen:
            continue
        seen.add(key)
        r["ip_hdr_checksum"]["ok" if iph["hdr_ok"] else "BAD"] += 1
        pl = iph["payload"]
        if iph["proto"] == 1 and len(pl) >= 8:
            r["icmp_checksum"]["ok" if (iph["truncated"] or csum(pl) == 0) else "BAD"] += 1
            t, c = pl[0], pl[1]
            if t == 8:
                ident, seq = struct.unpack("!HH", pl[4:8])
                data = pl[8:]
                r["echo_req"] += 1
                r["echo_ttls"][iph["ttl"]] += 1
                r["echo_df"]["DF=1" if iph["df"] else "DF=0"] += 1
                if data[8:16] == SIGNATURE:
                    r["echo_payload_signature_ok"] += 1
                    pad = data[16:]
                    if pad == bytes(i & 0xFF for i in range(len(pad))):
                        r["echo_payload_padding_ok"] += 1
                if iph["total_length"] > 600:
                    r["pmtud_probe_sizes"].append(iph["total_length"])
                    r["pmtud_probes_df"]["DF=1" if iph["df"] else "DF=0"] += 1
                echo_out[(iph["dst"], ident, seq)] = ts
            elif t == 0:
                ident, seq = struct.unpack("!HH", pl[4:8])
                r["echo_rep"] += 1
                k = (iph["src"], ident, seq)
                if k in echo_out:
                    r["echo_matched"] += 1
                    r["echo_rtts_ms"].append(round((ts - echo_out.pop(k)) * 1000, 3))
            elif t == 11:
                r["time_exceeded"] += 1
                q = parse_ip(pl[8:]) if len(pl) >= 28 else None
                if q and q["proto"] == 17 and len(pl) >= 8 + q["ihl"] + 4:
                    dport = struct.unpack("!H", pl[8 + q["ihl"] + 2:8 + q["ihl"] + 4])[0]
                    if 33434 <= dport < 33434 + 300:
                        r["time_exceeded_quotes_probe"] += 1
                        ttl = trace_ports_by_ttl.get(dport)
                        if ttl is not None:
                            r["time_exceeded_hops"].setdefault(ttl, set()).add(iph["src"])
            elif t == 3 and c == 4:
                nh = struct.unpack("!H", pl[6:8])[0]
                q = parse_ip(pl[8:]) if len(pl) >= 28 else None
                r["frag_needed"].append({
                    "from": iph["src"], "next_hop_mtu": nh,
                    "quoted_total_length": q["total_length"] if q else None,
                    "quoted_df": q["df"] if q else None,
                })
            elif t == 3 and c == 3:
                r["port_unreach"] += 1
            else:
                r["other_icmp"]["type%d/code%d" % (t, c)] += 1
        elif iph["proto"] == 17 and len(pl) >= 8:
            sport, dport, ulen = struct.unpack("!HHH", pl[:6])
            ok = udp_ok(iph, pl)
            r["udp_checksum"]["ok" if ok else "BAD"] += 1
            if dport == 53 or sport == 53:
                d = parse_dns(pl[8:])
                if d is None:
                    continue
                if not d["qr"]:
                    r["dns_queries"] += 1
                    fmt = (not d["malformed"] and d["opcode"] == 0 and d["qdcount"] == 1
                           and d["ancount"] == 0 and d["qtype"] == 1 and d["qclass"] == 1)
                    r["dns_format_ok"] += int(fmt)
                    dns_out[(iph["dst"], d["id"])] = (ts, d)
                    if len(r["dns_samples"]) < 2:
                        r["dns_samples"].append({"dst": iph["dst"], **d})
                else:
                    r["dns_responses"] += 1
                    k = (iph["src"], d["id"])
                    if k in dns_out:
                        r["dns_matched"] += 1
                        dns_out.pop(k)
            elif 33434 <= dport < 33434 + 300:
                r["trace_probes"] += 1
                r["trace_ttls"][iph["ttl"]] += 1
                r["trace_ports"].append(dport)
                trace_ports_by_ttl[dport] = iph["ttl"]
    r["dns_unanswered"] = len(dns_out)
    r["echo_unanswered"] = len(echo_out)
    r["time_exceeded_hops"] = {k: sorted(v) for k, v in sorted(r["time_exceeded_hops"].items())}
    for k in ("ip_hdr_checksum", "icmp_checksum", "udp_checksum", "echo_ttls", "echo_df",
              "trace_ttls", "pmtud_probes_df", "other_icmp"):
        r[k] = dict(r[k])
    rt = r["echo_rtts_ms"]
    r["echo_rtt_summary"] = (
        {"n": len(rt), "min": min(rt), "avg": round(sum(rt) / len(rt), 3), "max": max(rt)} if rt else None)
    r["trace_ports_range"] = [min(r["trace_ports"]), max(r["trace_ports"])] if r["trace_ports"] else None
    del r["trace_ports"]
    return r


def _count(d, key="ok"):
    return d.get(key, 0)


def markdown_table(results):
    """One row per capture: the checks of proposal section 5.3 at a glance."""
    rows = [
        "| Capture | Frames | Checksums OK (IP/ICMP/UDP) | Echo req/rep (matched) "
        "| TRACENET payload | Traceroute probes / Time Exceeded / Port Unreach "
        "| ICMP 3/4 (Next-Hop MTU) | PMTUD probe sizes (DF=1) | DNS q/r (RFC 1035 ok) |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        bad = sum(r[k].get("BAD", 0) for k in ("ip_hdr_checksum", "icmp_checksum", "udp_checksum"))
        sums = "%d/%d/%d%s" % (_count(r["ip_hdr_checksum"]), _count(r["icmp_checksum"]),
                               _count(r["udp_checksum"]), " (**%d BAD**)" % bad if bad else "")
        frag = ", ".join("%s: %d" % (f["from"], f["next_hop_mtu"]) for f in r["frag_needed"]) or "-"
        sizes = r["pmtud_probe_sizes"]
        sizes_txt = ("%d probes, %s" % (len(sizes), "/".join(str(s) for s in sorted(set(sizes), reverse=True)))
                     if sizes else "-")
        if sizes and r["pmtud_probes_df"].get("DF=0"):
            sizes_txt += " (**DF=0 present**)"
        rows.append("| %s | %d | %s | %d/%d (%d) | %d/%d | %d / %d / %d | %s | %s | %d/%d (%d) |" % (
            r["file"], r["frames"], sums,
            r["echo_req"], r["echo_rep"], r["echo_matched"],
            r["echo_payload_signature_ok"], r["echo_req"],
            r["trace_probes"], r["time_exceeded_quotes_probe"], r["port_unreach"],
            frag, sizes_txt,
            r["dns_queries"], r["dns_responses"], r["dns_format_ok"]))
    return "\n".join(rows)


if __name__ == "__main__":
    # python3 tools/pcap_validate.py ~/captures/fault_*/*.pcap            -> JSON
    # python3 tools/pcap_validate.py --markdown ~/captures/fault_*/*.pcap -> table
    args = sys.argv[1:]
    as_markdown = "--markdown" in args
    files = [a for a in args if a != "--markdown"]
    if not files:
        print(__doc__)
        print("usage: python3 tools/pcap_validate.py [--markdown] FILE.pcap ...")
        sys.exit(1)
    out = [analyse(p) for p in files]
    if as_markdown:
        print(markdown_table(out))
    else:
        print(json.dumps(out, indent=1, default=str))
