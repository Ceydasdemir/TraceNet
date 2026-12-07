
"""
TraceNet TNDP TCP Server

Supported TNDP messages:
    0x01 - Diagnostic Start
    0x02 - Binary TLV Metrics Report
    0x03 - Diagnostic Response (JSON)
    0x0E - Error Response (JSON)

The server receives network measurements,
runs the State-Machine and Rule-Based Diagnostic Engine,
and returns a diagnostic result.
"""

import argparse
import socket
import logging

from protocol.tndp import (
    HEADER_SIZE,
    create_message,
    parse_header,
    parse_message,
    encode_metrics,
    decode_metrics,
    decode_tlv_metrics,
    REQ_DIAGNOSTIC_START,
    RESP_METRIC_REPORT,
    RESP_ROOT_CAUSE_DIAGNOSIS,
    ERR_PROBE_FAILED,
)

from diagnostic_engine.engine import generate_diagnostic_report


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5050

SOCKET_TIMEOUT = 15
LISTEN_BACKLOG = 5

logger = logging.getLogger(__name__)


def receive_exact(sock, size):
    """Receive exactly the requested number of bytes."""

    data = b""

    while len(data) < size:

        chunk = sock.recv(size - len(data))

        if not chunk:
            raise ConnectionError(
                "Connection closed before all data was received"
            )

        data += chunk

    return data


def receive_tndp_message(sock):
    """Receive and validate a complete TNDP message."""

    header_bytes = receive_exact(sock, HEADER_SIZE)

    header = parse_header(header_bytes)

    payload_length = header[3]

    payload_bytes = receive_exact(
        sock,
        payload_length
    )

    message = header_bytes + payload_bytes

    parse_message(message)

    return message


def send_error_response(client_socket, error_code, message):
    """Send a TNDP Error Response (0x0E)."""

    error_data = {
        "error_code": error_code,
        "message": str(message)
    }

    response = create_message(
        ERR_PROBE_FAILED,
        encode_metrics(error_data)
    )

    client_socket.sendall(response)

    print("Sent TNDP Error Response:", error_code)


def safe_send_error_response(
    client_socket,
    error_code,
    message
):
    """
    Attempt to send an error response without
    terminating the server if transmission fails.
    """

    try:

        send_error_response(
            client_socket,
            error_code,
            message
        )

        return True

    except (OSError, ValueError, TypeError) as exc:

        print(
            "Could not send error response:",
            exc
        )

        return False


def receive_metric_report(client_socket):
    """
    Supported message flow:

        DIAGNOSTIC_START -> METRIC_REPORT

    Direct METRIC_REPORT is also accepted.
    """

    message = receive_tndp_message(client_socket)

    header, payload = parse_message(message)

    message_type = header[2]

    # Step 1: Diagnostic Start (0x01)

    if message_type == REQ_DIAGNOSTIC_START:

        print("Received: DIAGNOSTIC_START (0x01)")

        if payload:
            raise ValueError(
                "Diagnostic Start payload must be empty"
            )

        print("Waiting for Metrics Report...")

        message = receive_tndp_message(client_socket)

        header, payload = parse_message(message)

        message_type = header[2]

    # Step 2: Probe Failure (0x0E)

    if message_type == ERR_PROBE_FAILED:

        try:

            error_details = decode_metrics(payload)

        except ValueError:

            error_details = {
                "message": "Client probe failed"
            }

        print("Client reported probe failure:")
        print(error_details)

        return None

    # Step 3: Expect Metrics Report (0x02)

    if message_type != RESP_METRIC_REPORT:

        raise ValueError(
            "Expected TNDP Metrics Report (0x02)"
        )

    print("Received: METRIC_REPORT (0x02)")
    print("Payload Format: BINARY TLV")

    # Decode the binary TLV payload.

    metrics = decode_tlv_metrics(payload)

    return metrics


def handle_client(client_socket, client_address):
    """Process TNDP metrics and send diagnosis."""

    print("\nClient connected:", client_address)

    # Step 1: Receive Binary TLV metrics.

    metrics = receive_metric_report(client_socket)

    if metrics is None:

        print(
            "Diagnostic session ended: probe failure."
        )

        return

    print("\n=== Received Network Metrics ===")

    for key, value in metrics.items():

        print(f"{key}: {value}")

    # Step 2: Run the Diagnostic Engine FSM.

    diagnostic_result = generate_diagnostic_report(
        metrics
    )

    print("\n=== Diagnostic Analysis ===")

    print(
        "Detected Issues:",
        diagnostic_result["detected_issues"]
    )

    print(
        "Root Cause:",
        diagnostic_result["root_cause"]
    )

    print(
        "Severity:",
        diagnostic_result["severity"]
    )

    # Step 3: Prepare Diagnostic Response (0x03).
    # Diagnosis payload remains JSON.

    response_message = create_message(
        RESP_ROOT_CAUSE_DIAGNOSIS,
        encode_metrics(diagnostic_result)
    )

    # Step 4: Send the response.

    client_socket.sendall(response_message)

    print(
        "\nSent Diagnostic Response:",
        len(response_message),
        "bytes"
    )

    print("Client request completed.")


def handle_client_session(
    client_socket,
    client_address
):
    """
    Manage an individual client session.

    Session failures are handled independently so
    that the server can accept subsequent clients.
    """

    with client_socket:

        try:

            client_socket.settimeout(
                SOCKET_TIMEOUT
            )

            handle_client(
                client_socket,
                client_address
            )

        except (ValueError, TypeError) as exc:

            print("Client Request Error:", exc)

            safe_send_error_response(
                client_socket,
                "INVALID_REQUEST",
                str(exc)
            )

        except OSError as exc:

            print("Client Connection Error:", exc)

            safe_send_error_response(
                client_socket,
                "COMMUNICATION_ERROR",
                "TNDP communication failed"
            )

        except Exception:

            # Unexpected failures must not terminate
            # the entire server.

            logger.exception(
                "Unexpected client session error"
            )

            safe_send_error_response(
                client_socket,
                "INTERNAL_ERROR",
                "An unexpected diagnostic error occurred"
            )

    print("Client session closed.")


def start_server(
    host=DEFAULT_HOST,
    port=DEFAULT_PORT
):
    """Start TraceNet TCP Server."""

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    ) as server_socket:

        server_socket.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        server_socket.bind((host, port))

        server_socket.listen(
            LISTEN_BACKLOG
        )

        print("\n=== TraceNet TNDP Server ===")
        print("Server Address:", host)
        print("Server Port:", port)
        print("Status: LISTENING")

        try:

            while True:

                client_socket, client_address = (
                    server_socket.accept()
                )

                handle_client_session(
                    client_socket,
                    client_address
                )

        except KeyboardInterrupt:

            print("\nServer stopped.")


def main():

    parser = argparse.ArgumentParser(
        description="TraceNet TNDP TCP Server"
    )

    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help="Local address to listen on"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="Server TCP port"
    )

    args = parser.parse_args()

    start_server(
        args.host,
        args.port
    )


if __name__ == "__main__":
    main()
