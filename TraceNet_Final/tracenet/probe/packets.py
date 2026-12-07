"""Byte-level construction and parsing of IPv4, ICMP and UDP headers.

Everything in this file is pure Python (``struct``) and needs no privileges,
so it is fully unit-tested in ``tests/test_probe_packets.py``.

References
    RFC 791  - Internet Protocol (IPv4 header layout, DF flag)
    RFC 792  - Internet Control Message Protocol (Echo, Time Exceeded,
               Destination Unreachable, quoted original datagram)
    RFC 768  - User Datagram Protocol (header + pseudo-header checksum)
    RFC 1071 - Computing the Internet Checksum
    RFC 1191 - Path MTU Discovery (Next-Hop MTU field, plateau table)
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from typing import Optional

# --------------------------------------------------------------------------
# Protocol constants
# --------------------------------------------------------------------------
IPPROTO_ICMP = 1
IPPROTO_UDP = 17

IPV4_HEADER_LEN = 20          # header without options
ICMP_HEADER_LEN = 8
UDP_HEADER_LEN = 8
IPV4_MIN_MTU = 68             # RFC 791: every host must accept 68-byte datagrams

IP_FLAG_DF = 0x2              # "Don't Fragment"  (bit 1 of the 3-bit flags field)
IP_FLAG_MF = 0x1              # "More Fragments"

ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACH = 3
ICMP_ECHO_REQUEST = 8
ICMP_TIME_EXCEEDED = 11

# Destination Unreachable codes (RFC 792 / RFC 1122 / RFC 1812)
UNREACH_NET = 0
UNREACH_HOST = 1
UNREACH_PROTOCOL = 2
UNREACH_PORT = 3
UNREACH_FRAG_NEEDED = 4       # "Fragmentation Needed and DF Set"
UNREACH_NET_PROHIBITED = 9
UNREACH_HOST_PROHIBITED = 10
UNREACH_ADMIN_PROHIBITED = 13

ICMP_ERROR_TYPES = {ICMP_DEST_UNREACH, 4, 5, ICMP_TIME_EXCEEDED, 12}

ICMP_TYPE_NAMES = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    4: "Source Quench",
    5: "Redirect",
    8: "Echo Request",
    11: "Time Exceeded",
    12: "Parameter Problem",
}

UNREACH_CODE_NAMES = {
    0: "Net Unreachable",
    1: "Host Unreachable",
    2: "Protocol Unreachable",
    3: "Port Unreachable",
    4: "Fragmentation Needed and DF Set",
    5: "Source Route Failed",
    6: "Destination Network Unknown",
    7: "Destination Host Unknown",
    9: "Network Administratively Prohibited",
    10: "Host Administratively Prohibited",
    13: "Communication Administratively Prohibited",
}

# Traceroute-style annotations for unreachable codes ("!H", "!N", ...)
UNREACH_ANNOTATION = {0: "!N", 1: "!H", 2: "!P", 4: "!F", 9: "!X", 10: "!X", 13: "!X"}

# RFC 1191 section 7 - MTU plateau table, used when a legacy router sends
# Fragmentation Needed with a Next-Hop MTU of 0.
MTU_PLATEAUS = (65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 68)

# Every probe we emit carries this signature right after an 8-byte timestamp,
# which makes TraceNet packets trivial to spot in Wireshark
# (display filter:  icmp contains "TRACENET"  /  udp contains "TRACENET").
PAYLOAD_SIGNATURE = b"TRACENET"


# --------------------------------------------------------------------------
# Checksums
# --------------------------------------------------------------------------
def internet_checksum(data: bytes) -> int:
    """RFC 1071 one's-complement sum of 16-bit words.

    Returns the value that must be written into the checksum field.  Running
    the function over a buffer that already contains a correct checksum
    returns 0, which is how :func:`checksum_ok` validates received packets.
    """
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:                       # fold carries back into 16 bits
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def checksum_ok(data: bytes) -> bool:
    return internet_checksum(data) == 0


# --------------------------------------------------------------------------
# Payload
# --------------------------------------------------------------------------
def build_payload(size: int, timestamp: float = 0.0) -> bytes:
    """Probe payload: 8-byte send timestamp + b"TRACENET" + 0x00,0x01,... padding.

    The deterministic padding lets the PMTUD probes be inflated to any size
    while staying recognisable in a capture.
    """
    if size < 0:
        raise ValueError("payload size must be >= 0")
    head = struct.pack("!d", timestamp) + PAYLOAD_SIGNATURE
    if size <= len(head):
        return head[:size]
    pad = bytes(i & 0xFF for i in range(size - len(head)))
    return head + pad


def payload_timestamp(payload: bytes) -> Optional[float]:
    if len(payload) >= 16 and payload[8:16] == PAYLOAD_SIGNATURE:
        return struct.unpack("!d", payload[:8])[0]
    return None


# --------------------------------------------------------------------------
# IPv4
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class IPv4Header:
    version: int
    ihl: int                 # in 32-bit words
    tos: int
    total_length: int
    identification: int
    flags: int               # 3 bits: reserved, DF, MF
    fragment_offset: int     # in 8-byte units
    ttl: int
    protocol: int
    checksum: int
    src: str
    dst: str

    @property
    def header_length(self) -> int:
        return self.ihl * 4

    @property
    def dont_fragment(self) -> bool:
        return bool(self.flags & IP_FLAG_DF)


def parse_ipv4_header(data: bytes) -> IPv4Header:
    if len(data) < IPV4_HEADER_LEN:
        raise ValueError("buffer too short for an IPv4 header (%d bytes)" % len(data))
    (ver_ihl, tos, total_length, ident, flags_frag, ttl, proto, csum,
     src, dst) = struct.unpack("!BBHHHBBH4s4s", data[:IPV4_HEADER_LEN])
    version, ihl = ver_ihl >> 4, ver_ihl & 0x0F
    if version != 4:
        raise ValueError("not an IPv4 packet (version=%d)" % version)
    if ihl < 5 or len(data) < ihl * 4:
        raise ValueError("invalid IHL %d" % ihl)
    return IPv4Header(
        version=version, ihl=ihl, tos=tos, total_length=total_length,
        identification=ident, flags=flags_frag >> 13,
        fragment_offset=flags_frag & 0x1FFF, ttl=ttl, protocol=proto,
        checksum=csum, src=socket.inet_ntoa(src), dst=socket.inet_ntoa(dst),
    )


def build_ipv4_header(*, src: str, dst: str, payload_length: int, protocol: int,
                      ttl: int = 64, identification: int = 0,
                      dont_fragment: bool = False, tos: int = 0) -> bytes:
    """Hand-built 20-byte IPv4 header (used with IP_HDRINCL / IPPROTO_RAW).

    ``src`` may be "0.0.0.0": Linux then fills in the source address of the
    outgoing route.  The kernel also re-computes the header checksum and
    total length for raw sockets, but we compute both ourselves so the bytes
    we hand to the kernel are already a valid datagram.
    """
    total_length = IPV4_HEADER_LEN + payload_length
    if total_length > 0xFFFF:
        raise ValueError("IPv4 datagram larger than 65535 bytes")
    flags_frag = (IP_FLAG_DF << 13) if dont_fragment else 0
    hdr = struct.pack("!BBHHHBBH4s4s", (4 << 4) | 5, tos, total_length,
                      identification & 0xFFFF, flags_frag, ttl, protocol, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    csum = internet_checksum(hdr)
    return hdr[:10] + struct.pack("!H", csum) + hdr[12:]


# --------------------------------------------------------------------------
# ICMP
# --------------------------------------------------------------------------
def build_icmp_echo_request(identifier: int, sequence: int, payload: bytes) -> bytes:
    """ICMP Echo Request (type 8, code 0) with a correct checksum."""
    header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, 0,
                         identifier & 0xFFFF, sequence & 0xFFFF)
    csum = internet_checksum(header + payload)
    return struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, csum,
                       identifier & 0xFFFF, sequence & 0xFFFF) + payload


@dataclass(frozen=True)
class QuotedDatagram:
    """The original datagram an ICMP error message carries back (RFC 792).

    Routers must quote the original IP header plus at least the first 8 bytes
    of its payload - exactly enough to recover the ICMP id/seq or the UDP
    ports, which is how a probe is matched to the error it caused.
    """
    ip: IPv4Header
    transport: bytes         # first bytes after the quoted IP header

    @property
    def icmp_type(self) -> Optional[int]:
        return self.transport[0] if self.ip.protocol == IPPROTO_ICMP and len(self.transport) >= 1 else None

    @property
    def icmp_id_seq(self) -> Optional[tuple]:
        if self.ip.protocol == IPPROTO_ICMP and len(self.transport) >= 8:
            return struct.unpack("!HH", self.transport[4:8])
        return None

    @property
    def udp_ports(self) -> Optional[tuple]:
        if self.ip.protocol == IPPROTO_UDP and len(self.transport) >= 4:
            return struct.unpack("!HH", self.transport[:4])
        return None


@dataclass(frozen=True)
class IcmpMessage:
    type: int
    code: int
    checksum: int
    rest: bytes              # the 4 "rest of header" bytes (id/seq, MTU, ...)
    body: bytes              # everything after the 8-byte ICMP header
    checksum_valid: bool

    @property
    def identifier(self) -> int:
        return struct.unpack("!H", self.rest[:2])[0]

    @property
    def sequence(self) -> int:
        return struct.unpack("!H", self.rest[2:4])[0]

    @property
    def is_error(self) -> bool:
        return self.type in ICMP_ERROR_TYPES

    @property
    def is_frag_needed(self) -> bool:
        return self.type == ICMP_DEST_UNREACH and self.code == UNREACH_FRAG_NEEDED

    @property
    def next_hop_mtu(self) -> Optional[int]:
        """RFC 1191: bytes 6-7 of a Type 3 Code 4 message hold the Next-Hop MTU
        (bytes 4-5 are unused and must be zero)."""
        if not self.is_frag_needed:
            return None
        return struct.unpack("!H", self.rest[2:4])[0]

    def quoted(self) -> Optional[QuotedDatagram]:
        if not self.is_error:
            return None
        try:
            ip = parse_ipv4_header(self.body)
        except ValueError:
            return None
        return QuotedDatagram(ip=ip, transport=self.body[ip.header_length:])

    def describe(self) -> str:
        name = ICMP_TYPE_NAMES.get(self.type, "Type %d" % self.type)
        if self.type == ICMP_DEST_UNREACH:
            name += " / " + UNREACH_CODE_NAMES.get(self.code, "Code %d" % self.code)
        elif self.code:
            name += " / Code %d" % self.code
        return name


def parse_icmp(data: bytes) -> IcmpMessage:
    if len(data) < ICMP_HEADER_LEN:
        raise ValueError("buffer too short for an ICMP header")
    icmp_type, code, csum = struct.unpack("!BBH", data[:4])
    return IcmpMessage(type=icmp_type, code=code, checksum=csum,
                       rest=data[4:8], body=data[8:],
                       checksum_valid=checksum_ok(data))


@dataclass(frozen=True)
class ReceivedIcmp:
    """An ICMP packet as read from a SOCK_RAW/IPPROTO_ICMP socket on Linux
    (the kernel hands us the full IP header in front of the ICMP message)."""
    ip: IPv4Header
    icmp: IcmpMessage


def parse_received_icmp(packet: bytes) -> ReceivedIcmp:
    ip = parse_ipv4_header(packet)
    if ip.protocol != IPPROTO_ICMP:
        raise ValueError("not an ICMP datagram (protocol=%d)" % ip.protocol)
    end = min(len(packet), ip.total_length) if ip.total_length else len(packet)
    return ReceivedIcmp(ip=ip, icmp=parse_icmp(packet[ip.header_length:end]))


def next_lower_plateau(size: int) -> int:
    """RFC 1191 plateau strictly below ``size`` (for Next-Hop MTU == 0)."""
    for plateau in MTU_PLATEAUS:
        if plateau < size:
            return plateau
    return IPV4_MIN_MTU


# --------------------------------------------------------------------------
# UDP
# --------------------------------------------------------------------------
def build_udp_datagram(*, src: str, dst: str, src_port: int, dst_port: int,
                       payload: bytes) -> bytes:
    """UDP header + payload with the RFC 768 pseudo-header checksum."""
    length = UDP_HEADER_LEN + len(payload)
    header = struct.pack("!HHHH", src_port, dst_port, length, 0)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src), socket.inet_aton(dst),
                         0, IPPROTO_UDP, length)
    csum = internet_checksum(pseudo + header + payload)
    if csum == 0:                       # 0 means "no checksum" in IPv4 UDP
        csum = 0xFFFF
    return struct.pack("!HHHH", src_port, dst_port, length, csum) + payload


def udp_checksum_ok(src: str, dst: str, segment: bytes) -> bool:
    if len(segment) < UDP_HEADER_LEN:
        return False
    if struct.unpack("!H", segment[6:8])[0] == 0:
        return True                     # checksum not used
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src), socket.inet_aton(dst),
                         0, IPPROTO_UDP, len(segment))
    return checksum_ok(pseudo + segment)
