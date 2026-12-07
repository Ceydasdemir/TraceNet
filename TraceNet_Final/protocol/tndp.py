
import ipaddress
import json
import math
import struct


MAGIC_BYTES = b"TN"
VERSION = 1

HEADER_FORMAT = "!2sBBHH"
HEADER_SIZE = 8
MAX_PAYLOAD_SIZE = 65535


# Message Types

REQ_DIAGNOSTIC_START = 0x01
RESP_METRIC_REPORT = 0x02
RESP_ROOT_CAUSE_DIAGNOSIS = 0x03
ERR_PROBE_FAILED = 0x0E

VALID_MESSAGE_TYPES = {
    REQ_DIAGNOSTIC_START,
    RESP_METRIC_REPORT,
    RESP_ROOT_CAUSE_DIAGNOSIS,
    ERR_PROBE_FAILED
}


# TLV Types

TLV_ICMP_RTT = 0x10
TLV_PACKET_LOSS = 0x11
TLV_DISCOVERED_PMTU = 0x12
TLV_DNS_LATENCY = 0x13

TLV_GATEWAY_REACHABLE = 0x14
TLV_DNS_SUCCESS = 0x15
TLV_INTERNET_REACHABLE = 0x16
TLV_EXPECTED_MTU = 0x17
TLV_DNS_RESOLVER_RESULTS = 0x18

# Type = 1 byte, Length = 1 byte
TLV_HEADER_FORMAT = "!BB"
TLV_HEADER_SIZE = 2

# Numeric metrics use unsigned big-endian integers.
# Time values are rounded to whole milliseconds.
NUMERIC_METRICS = {
    "rtt_ms": (
        TLV_ICMP_RTT, "!I", 4, 0, 4294967295
    ),
    "packet_loss_percent": (
        TLV_PACKET_LOSS, "!B", 1, 0, 100
    ),
    "path_mtu": (
        TLV_DISCOVERED_PMTU, "!H", 2, 1, 65535
    ),
    "dns_response_time_ms": (
        TLV_DNS_LATENCY, "!I", 4, 0, 4294967295
    ),
    "expected_mtu": (
        TLV_EXPECTED_MTU, "!H", 2, 1, 65535
    )
}

BOOLEAN_METRICS = {
    "gateway_reachable": TLV_GATEWAY_REACHABLE,
    "dns_success": TLV_DNS_SUCCESS,
    "internet_reachable": TLV_INTERNET_REACHABLE
}

NUMERIC_TYPES = {
    spec[0]: (name, *spec[1:])
    for name, spec in NUMERIC_METRICS.items()
}

BOOLEAN_TYPES = {
    tlv_type: name
    for name, tlv_type in BOOLEAN_METRICS.items()
}

VALID_TLV_TYPES = (
    set(NUMERIC_TYPES)
    | set(BOOLEAN_TYPES)
    | {TLV_DNS_RESOLVER_RESULTS}
)


# TNDP Header

def create_header(message_type, payload_length):

    if message_type not in VALID_MESSAGE_TYPES:
        raise ValueError("Unsupported TNDP message type")

    if type(payload_length) is not int:
        raise TypeError("Payload length must be an integer")

    if not 0 <= payload_length <= MAX_PAYLOAD_SIZE:
        raise ValueError("Invalid TNDP payload length")

    return struct.pack(
        HEADER_FORMAT,
        MAGIC_BYTES,
        VERSION,
        message_type,
        payload_length,
        0
    )


def parse_header(header):

    if not isinstance(header, bytes):
        raise TypeError("TNDP header must be bytes")

    if len(header) != HEADER_SIZE:
        raise ValueError("Invalid TNDP header size")

    fields = struct.unpack(HEADER_FORMAT, header)

    magic, version, message_type, length, reserved = fields

    if magic != MAGIC_BYTES:
        raise ValueError("Invalid TNDP magic bytes")

    if version != VERSION:
        raise ValueError("Unsupported TNDP version")

    if reserved != 0:
        raise ValueError("Invalid reserved field")

    if message_type not in VALID_MESSAGE_TYPES:
        raise ValueError("Unsupported TNDP message type")

    return fields


# TNDP Message

def create_message(message_type, payload):

    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")

    if len(payload) > MAX_PAYLOAD_SIZE:
        raise ValueError("TNDP payload exceeds maximum size")

    header = create_header(message_type, len(payload))

    return header + payload


def parse_message(message):

    if not isinstance(message, bytes):
        raise TypeError("TNDP message must be bytes")

    if len(message) < HEADER_SIZE:
        raise ValueError("TNDP message is too short")

    header = parse_header(message[:HEADER_SIZE])
    payload = message[HEADER_SIZE:]

    if len(payload) != header[3]:
        raise ValueError("TNDP payload length mismatch")

    return header, payload


# Legacy JSON Functions

def encode_metrics(metrics):

    if not isinstance(metrics, dict):
        raise TypeError("Metrics must be a dictionary")

    try:
        json_data = json.dumps(
            metrics,
            allow_nan=False
        )

    except (TypeError, ValueError) as error:
        raise ValueError("Invalid metrics data") from error

    payload = json_data.encode("utf-8")

    if len(payload) > MAX_PAYLOAD_SIZE:
        raise ValueError("TNDP payload exceeds maximum size")

    return payload


def decode_metrics(payload):

    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")

    try:
        json_data = payload.decode("utf-8")

        def reject_constant(value):
            raise ValueError("Invalid JSON constant")

        metrics = json.loads(
            json_data,
            parse_constant=reject_constant
        )

    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError
    ) as error:
        raise ValueError("Invalid TNDP JSON payload") from error

    if not isinstance(metrics, dict):
        raise ValueError("TNDP JSON payload must be an object")

    return metrics


# TLV Utilities

def _add_tlv(payload, tlv_type, value_bytes):

    if len(value_bytes) > 255:
        raise ValueError("TLV value exceeds 255 bytes")

    payload.extend(
        struct.pack("!BB", tlv_type, len(value_bytes))
    )

    payload.extend(value_bytes)


def _encode_resolvers(results):
    """
    Binary resolver representation:

    Count: 1 byte
    Each resolver:
        IPv4 address: 4 bytes
        Success:      1 byte
    """

    if not isinstance(results, dict):
        raise ValueError(
            "dns_resolver_results must be a dictionary"
        )

    if len(results) > 50:
        raise ValueError("Too many DNS resolvers")

    value = bytearray([len(results)])

    for address, success in results.items():

        try:
            ip = ipaddress.IPv4Address(address)

        except (
            ipaddress.AddressValueError,
            TypeError
        ) as error:
            raise ValueError(
                "DNS resolver must be an IPv4 address"
            ) from error

        if type(success) is not bool:
            raise ValueError(
                "DNS resolver status must be boolean"
            )

        value.extend(ip.packed)
        value.append(int(success))

    return bytes(value)


def _decode_resolvers(value):

    if not value:
        raise ValueError("Empty DNS resolver TLV")

    count = value[0]

    if count > 50 or len(value) != 1 + count * 5:
        raise ValueError("Invalid DNS resolver TLV length")

    results = {}
    offset = 1

    for _ in range(count):

        address = str(
            ipaddress.IPv4Address(
                value[offset:offset + 4]
            )
        )

        status = value[offset + 4]

        if status not in (0, 1):
            raise ValueError("Invalid DNS resolver status")

        if address in results:
            raise ValueError("Duplicate DNS resolver")

        results[address] = bool(status)
        offset += 5

    return results


# TLV Encoding

def encode_tlv_metrics(metrics):

    if not isinstance(metrics, dict):
        raise TypeError("Metrics must be a dictionary")

    supported_names = (
        set(NUMERIC_METRICS)
        | set(BOOLEAN_METRICS)
        | {"dns_resolver_results"}
    )

    unknown = set(metrics) - supported_names

    if unknown:
        raise ValueError(
            "Unsupported TNDP metric fields: "
            + ", ".join(sorted(map(str, unknown)))
        )

    payload = bytearray()

    # Numeric measurements
    for name, spec in NUMERIC_METRICS.items():

        # A missing field is different from an
        # explicitly unavailable measurement.
        if name not in metrics:
            continue

        tlv_type, fmt, size, minimum, maximum = spec
        value = metrics[name]

        if value is None:

            # Preserve unavailable Path MTU measurements
            # using a zero-length PMTU TLV.
            if name == "path_mtu":
                _add_tlv(payload, tlv_type, b"")

            continue

        if type(value) not in (int, float):
            raise ValueError(
                f"Invalid numeric metric: {name}"
            )

        if not math.isfinite(value):
            raise ValueError(
                f"Non-finite metric: {name}"
            )

        if not minimum <= value <= maximum:
            raise ValueError(
                f"Metric out of range: {name}"
            )

        integer_value = round(value)

        value_bytes = struct.pack(
            fmt, integer_value
        )

        _add_tlv(payload, tlv_type, value_bytes)

    # Boolean measurements
    for name, tlv_type in BOOLEAN_METRICS.items():

        if metrics.get(name) is None:
            continue

        value = metrics[name]

        if type(value) is not bool:
            raise ValueError(
                f"Boolean metric required: {name}"
            )

        _add_tlv(
            payload,
            tlv_type,
            bytes([int(value)])
        )

    # DNS resolver results
    if metrics.get("dns_resolver_results") is not None:

        value_bytes = _encode_resolvers(
            metrics["dns_resolver_results"]
        )

        _add_tlv(
            payload,
            TLV_DNS_RESOLVER_RESULTS,
            value_bytes
        )

    if len(payload) > MAX_PAYLOAD_SIZE:
        raise ValueError("TNDP TLV payload too large")

    return bytes(payload)


# TLV Decoding

def decode_tlv_metrics(payload):

    if not isinstance(payload, bytes):
        raise TypeError("TLV payload must be bytes")

    metrics = {}
    seen_types = set()
    offset = 0

    while offset < len(payload):

        if len(payload) - offset < TLV_HEADER_SIZE:
            raise ValueError("Incomplete TNDP TLV header")

        tlv_type, value_length = struct.unpack(
            TLV_HEADER_FORMAT,
            payload[offset:offset + TLV_HEADER_SIZE]
        )

        offset += TLV_HEADER_SIZE

        if tlv_type not in VALID_TLV_TYPES:
            raise ValueError("Unsupported TNDP TLV type")

        if tlv_type in seen_types:
            raise ValueError("Duplicate TNDP TLV type")

        seen_types.add(tlv_type)

        if len(payload) - offset < value_length:
            raise ValueError("Incomplete TNDP TLV value")

        value_bytes = payload[
            offset:offset + value_length
        ]

        offset += value_length

        # A zero-length PMTU TLV represents an
        # unavailable measurement, not an invalid packet.
        if (
            tlv_type == TLV_DISCOVERED_PMTU
            and value_length == 0
        ):
            metrics["path_mtu"] = None
            continue

        if tlv_type in NUMERIC_TYPES:

            name, fmt, expected_size, minimum, maximum = (
                NUMERIC_TYPES[tlv_type]
            )

            if value_length != expected_size:
                raise ValueError(
                    f"Invalid TLV length for {name}"
                )

            value = struct.unpack(
                fmt, value_bytes
            )[0]

            if not minimum <= value <= maximum:
                raise ValueError(
                    f"Invalid TLV value for {name}"
                )

            metrics[name] = value

        elif tlv_type in BOOLEAN_TYPES:

            if value_length != 1:
                raise ValueError(
                    "Invalid boolean TLV length"
                )

            if value_bytes[0] not in (0, 1):
                raise ValueError(
                    "Invalid boolean TLV value"
                )

            name = BOOLEAN_TYPES[tlv_type]
            metrics[name] = bool(value_bytes[0])

        elif tlv_type == TLV_DNS_RESOLVER_RESULTS:

            metrics["dns_resolver_results"] = (
                _decode_resolvers(value_bytes)
            )

    return metrics