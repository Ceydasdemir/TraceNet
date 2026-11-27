
import struct
import json

MAGIC_BYTES = b"TN"
VERSION = 1

HEADER_SIZE = 8
MAX_PAYLOAD_SIZE = 65535

# TNDP Message Types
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


def create_header(message_type, payload_length):
    if message_type not in VALID_MESSAGE_TYPES:
        raise ValueError("Unsupported TNDP message type")

    if type(payload_length) is not int:
        raise TypeError("Payload length must be an integer")

    if not 0 <= payload_length <= MAX_PAYLOAD_SIZE:
        raise ValueError("Invalid TNDP payload length")

    return struct.pack(
        "!2sBBHH",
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

    magic, version, message_type, payload_length, reserved = struct.unpack(
        "!2sBBHH",
        header
    )

    if magic != MAGIC_BYTES:
        raise ValueError("Invalid TNDP magic bytes")

    if version != VERSION:
        raise ValueError("Unsupported TNDP version")

    if reserved != 0:
        raise ValueError("Invalid reserved field")

    if message_type not in VALID_MESSAGE_TYPES:
        raise ValueError("Unsupported TNDP message type")

    return magic, version, message_type, payload_length, reserved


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

    header = message[:HEADER_SIZE]
    payload = message[HEADER_SIZE:]

    parsed_header = parse_header(header)

    payload_length = parsed_header[3]

    if len(payload) != payload_length:
        raise ValueError("TNDP payload length mismatch")

    return parsed_header, payload


def encode_metrics(metrics):
    if not isinstance(metrics, dict):
        raise TypeError("Metrics must be a dictionary")

    try:
        json_data = json.dumps(metrics, allow_nan=False)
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
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise ValueError("Invalid TNDP JSON payload") from error

    if not isinstance(metrics, dict):
        raise ValueError("TNDP JSON payload must be an object")

    return metrics
