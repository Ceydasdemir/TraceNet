"""Socket helpers shared by the ping, traceroute and PMTUD probes.

No OS utility is ever executed (no os.system / subprocess): interface data is
read with ioctl() on a socket and routing data from /proc/net/route.
"""

from __future__ import annotations

import errno
import os
import random
import select
import socket
import struct
import time
from typing import Callable, Iterator, Optional, Tuple

from .packets import ReceivedIcmp, parse_received_icmp

# Linux socket option numbers that the ``socket`` module does not always export.
IP_MTU_DISCOVER = getattr(socket, "IP_MTU_DISCOVER", 10)
IP_MTU = getattr(socket, "IP_MTU", 14)
IP_PMTUDISC_DONT = 0      # never set DF
IP_PMTUDISC_DO = 2        # always set DF, honour the kernel's PMTU cache
IP_PMTUDISC_PROBE = 3     # always set DF, IGNORE the PMTU cache (what probing needs)

SIOCGIFADDR = 0x8915
SIOCGIFMTU = 0x8921

# /proc/net/route flag bits
RTF_UP = 0x0001
RTF_GATEWAY = 0x0002
RTF_REJECT = 0x0200


class ProbeError(Exception):
    """Base class for probe failures (maps to TNDP ERR_PROBE_FAILED, 0x0E)."""


class ProbePrivilegeError(ProbeError):
    """Raw sockets need root or CAP_NET_RAW (also mapped to ERR_PROBE_FAILED)."""


def errno_name(err: OSError) -> str:
    return errno.errorcode.get(err.errno, str(err.errno)) if err.errno else str(err)


def resolve_ipv4(host: str) -> str:
    """Accept a dotted quad or a host name (resolved once via the system stub
    resolver; DNS measurement itself is the DNS module's job)."""
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        pass
    try:
        return socket.gethostbyname(host)
    except OSError as exc:
        raise ProbeError("cannot resolve %r: %s" % (host, exc)) from exc


def new_probe_id() -> int:
    """16-bit ICMP identifier: PID mixed with randomness so that two TraceNet
    instances (or a system ping) on the same host never steal each other's
    replies."""
    return (os.getpid() ^ random.getrandbits(16)) & 0xFFFF


def open_raw_socket(protocol: int, *, hdrincl: bool = False) -> socket.socket:
    """socket(AF_INET, SOCK_RAW, protocol) with a clear error when unprivileged."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, protocol)
    except PermissionError as exc:
        raise ProbePrivilegeError(
            "raw sockets require root or CAP_NET_RAW "
            "(run with sudo, or: sudo setcap cap_net_raw+ep $(readlink -f $(which python3)))"
        ) from exc
    if hdrincl:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    # Big receive buffer: a raw ICMP socket gets a copy of *every* ICMP packet
    # the host receives, so we do not want to drop ours under load.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    sock.setblocking(False)
    return sock


def check_raw_privileges() -> None:
    open_raw_socket(socket.IPPROTO_ICMP).close()


def source_address_for(dst: str) -> str:
    """Local address the kernel would use to reach ``dst``.  connect() on a
    UDP socket only performs the route lookup - no packet is sent."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dst, 9))
        return s.getsockname()[0]
    finally:
        s.close()


def _ifreq(sock: socket.socket, request: int, ifname: str) -> bytes:
    # fcntl only exists on Unix; importing it here (not at module level) keeps
    # the probe package importable on Windows, so the pure-Python unit tests
    # (packets, results, PMTUD logic) also run on the team's Windows machines.
    import fcntl
    return fcntl.ioctl(sock.fileno(), request,
                       struct.pack("256s", ifname.encode()[:15]))


def interface_for_address(addr: str) -> Optional[Tuple[str, int]]:
    """(interface name, MTU) of the local interface that owns ``addr``."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _, name in socket.if_nameindex():
            try:
                ifaddr = socket.inet_ntoa(_ifreq(s, SIOCGIFADDR, name)[20:24])
            except OSError:
                continue                      # interface without IPv4
            if ifaddr == addr:
                mtu = struct.unpack("i", _ifreq(s, SIOCGIFMTU, name)[16:20])[0]
                return name, mtu
    finally:
        s.close()
    return None


def egress_interface(dst: str) -> Optional[Tuple[str, int]]:
    try:
        return interface_for_address(source_address_for(dst))
    except OSError:
        return None


def read_default_routes(path: str = "/proc/net/route") -> list:
    """All IPv4 default routes, lowest metric first.

    Each entry: {"iface", "gateway", "metric", "type"} where type is
    "gateway", "direct" or "blackhole" (blackhole/unreachable default routes
    are listed with interface "*" - exactly what the Gateway Outage test
    `ip route add blackhole default` creates).
    """
    routes = []
    try:
        with open(path) as fh:
            next(fh)
            for line in fh:
                f = line.split()
                if len(f) < 8 or f[1] != "00000000" or f[7] != "00000000":
                    continue
                flags, metric = int(f[3], 16), int(f[6])
                gw = socket.inet_ntoa(struct.pack("<I", int(f[2], 16)))
                if f[0] == "*" or flags & RTF_REJECT:
                    kind = "blackhole"
                elif flags & RTF_GATEWAY:
                    kind = "gateway"
                else:
                    kind = "direct"
                routes.append({"iface": f[0], "gateway": gw if kind == "gateway" else None,
                               "metric": metric, "type": kind})
    except (OSError, StopIteration):
        pass
    routes.sort(key=lambda r: r["metric"])
    return routes


def recv_icmp_until(sock: socket.socket, deadline: float,
                    accept: Callable[[ReceivedIcmp, float], bool]) -> Iterator[Tuple[ReceivedIcmp, float]]:
    """Yield (packet, receive_time) for ICMP packets until ``deadline``
    (time.perf_counter() based) or until the caller stops iterating.

    ``accept`` filters out the ICMP traffic that is not ours; malformed
    packets are skipped.  Pending socket errors that Linux reports on raw
    sockets after an ICMP error (EMSGSIZE, EHOSTUNREACH, ...) are ignored:
    the ICMP packet itself is still delivered on the next read.
    """
    while True:
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            return
        try:
            ready, _, _ = select.select([sock], [], [], remaining)
        except InterruptedError:
            continue
        if not ready:
            return
        try:
            data, _ = sock.recvfrom(65535)
        except (BlockingIOError, InterruptedError):
            continue
        except OSError:
            continue                                  # consumed pending sk_err
        now = time.perf_counter()
        try:
            pkt = parse_received_icmp(data)
        except ValueError:
            continue
        if accept(pkt, now):
            yield pkt, now
