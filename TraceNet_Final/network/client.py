
"""
TraceNet TNDP TCP Client

Sends:
    0x01 - Diagnostic Start
    0x02 - Binary TLV Metrics Report

Receives:
    0x03 - Diagnostic Result (JSON)
    0x0E - Error Response (JSON)

Modes:
    LIVE      - Real network measurements on Linux
    SIMULATED - Demonstration mode for development
"""

import argparse
import socket
import sys

from protocol.tndp import (
    HEADER_SIZE,
    create_message,
    parse_header,
    parse_message,
    encode_tlv_metrics,
    decode_metrics,
    REQ_DIAGNOSTIC_START,
    RESP_METRIC_REPORT,
    RESP_ROOT_CAUSE_DIAGNOSIS,
    ERR_PROBE_FAILED
)

from integration.collector import collect_metrics
from diagnostic_engine.rules import DEFAULT_EXPECTED_MTU


DEFAULT_SERVER_HOST = "127.0.0.1"
DEFAULT_SERVER_PORT = 5050
DEFAULT_TARGET = "8.8.8.8"
DEFAULT_DOMAIN = "google.com"
SOCKET_TIMEOUT = 15


def receive_exact(sock, size):
    """Receive exactly size bytes from TCP."""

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
    """Receive one complete TNDP message."""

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


def create_simulated_probe_report():
    """Return sample measurements for demonstration only."""

    return {
        "default_route_blackholed": False,

        "gateway_ping": {
            "reachable": True
        },

        "target_ping": {
            "sent": 5,
            "received": 4,
            "reachable": True,
            "loss_pct": 20.0,
            "rtt_avg_ms": 35.5
        },

        "pmtud": {
            "pmtu": 1400
        }
    }


def collect_live_probe_report(target):
    """Collect real network measurements using ProbeEngine."""

    if not sys.platform.startswith("linux"):
        raise RuntimeError(
            "Live raw socket measurements require Linux. "
            "Use --simulate for demonstration on Windows."
        )

    # Import Linux-specific modules only in live mode.
    from tracenet.probe.engine import ProbeEngine
    from tracenet.probe.netutil import ProbeError

    probe_engine = ProbeEngine(
        ping_count=10,
        timeout=1.0,
        interval=0.2,
        trace_mode="udp",
        max_hops=30,
        pmtud_mode="hdrincl",
        run_gateway_ping=True,
        run_traceroute=True,
        run_pmtud=True
    )

    print("\nCollecting live network measurements...")

    try:
        probe_report = probe_engine.collect(target)

    except (ProbeError, OSError) as error:
        raise RuntimeError(
            f"Probe Engine failed: {error}"
        ) from error

    probe_data = probe_report.to_dict()

    if probe_data.get("errors"):
        print("\nProbe Engine Warnings:")

        for error in probe_data["errors"]:
            print("-", error)

    print("\nDetected Gateway:", probe_data.get("gateway"))

    return probe_data


def display_diagnostic_report(diagnostic_result):
    """Display the diagnostic response received from the server."""

    print("\n=== Received Diagnostic Report ===")

    print("Status:", diagnostic_result["status"])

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

    print(
        "Description:",
        diagnostic_result["description"]
    )

    print(
        "Warnings:",
        diagnostic_result["warnings"]
    )


def main(
    server_host=DEFAULT_SERVER_HOST,
    server_port=DEFAULT_SERVER_PORT,
    target=DEFAULT_TARGET,
    domain_name=DEFAULT_DOMAIN,
    simulate=False,
    expected_mtu=DEFAULT_EXPECTED_MTU
):

    print("\n=== TraceNet TNDP Client ===")
    print("DNS Mode: LIVE")

    print(
        "Probe Mode:",
        "SIMULATED" if simulate else "LIVE"
    )

    print("Target Server:", server_host)
    print("Target Port:", server_port)
    print("Probe Target:", target)

    # Step 1: Collect probe measurements.

    if simulate:

        print(
            "\nWARNING: Probe measurements are simulated "
            "and do not represent the current network."
        )

        probe_report = create_simulated_probe_report()

    else:
        probe_report = collect_live_probe_report(target)

    # Step 2: Collect DNS measurements and merge results.

    print("\nCollecting DNS measurements...")

    metrics = collect_metrics(
        probe_report=probe_report,
        domain_name=domain_name,
        resolver_list=[
            "8.8.8.8",
            "1.1.1.1",
            "9.9.9.9"
        ],
        repeat_count=2
    )

    metrics["expected_mtu"] = expected_mtu

    print("\n=== Integrated Network Metrics ===")

    for key, value in metrics.items():
        print(f"{key}: {value}")

    # Step 3: Create Diagnostic Start (0x01).

    start_message = create_message(
        REQ_DIAGNOSTIC_START,
        b""
    )

    # Step 4: Encode metrics as BINARY TLV.

    metrics_payload = encode_tlv_metrics(metrics)

    metrics_message = create_message(
        RESP_METRIC_REPORT,
        metrics_payload
    )

    print("\n=== Outgoing TNDP Messages ===")

    print(
        "Diagnostic Start Size:",
        len(start_message),
        "bytes"
    )

    print(
        "Metrics Report Size:",
        len(metrics_message),
        "bytes"
    )

    print("Metrics Payload Format: BINARY TLV")

    # Step 5: Connect to the server.

    print("\nConnecting to server...")

    with socket.create_connection(
        (server_host, server_port),
        timeout=SOCKET_TIMEOUT
    ) as client_socket:

        client_socket.settimeout(SOCKET_TIMEOUT)

        # Step 6: Send Diagnostic Start.

        client_socket.sendall(start_message)

        print("Diagnostic Start (0x01): SENT")

        # Step 7: Send Binary TLV Metrics.

        client_socket.sendall(metrics_message)

        print("Binary TLV Metrics Report (0x02): SENT")

        # Step 8: Receive response.

        response_message = receive_tndp_message(
            client_socket
        )

    # Step 9: Parse response.

    response_header, response_payload = parse_message(
        response_message
    )

    response_type = response_header[2]

    if response_type == ERR_PROBE_FAILED:

        error_result = decode_metrics(
            response_payload
        )

        print("\n=== TNDP Error Response ===")

        print(
            "Error Code:",
            error_result.get("error_code")
        )

        print(
            "Message:",
            error_result.get("message")
        )

        raise RuntimeError(
            "TNDP server returned an error"
        )

    if response_type != RESP_ROOT_CAUSE_DIAGNOSIS:
        raise ValueError(
            "Unexpected TNDP response type"
        )

    # Step 10: Decode and display JSON diagnosis.

    diagnostic_result = decode_metrics(
        response_payload
    )

    display_diagnostic_report(diagnostic_result)

    print(
        "\nReceived TNDP Response Size:",
        len(response_message),
        "bytes"
    )

    print("\nTNDP Client-Server Communication: PASSED")

    return diagnostic_result


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="TraceNet TNDP TCP Client"
    )

    parser.add_argument(
        "--host",
        default=DEFAULT_SERVER_HOST,
        help="Server IP address"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_SERVER_PORT,
        help="Server TCP port"
    )

    parser.add_argument(
        "--target",
        default=DEFAULT_TARGET,
        help="Network measurement target"
    )

    parser.add_argument(
        "--domain",
        default=DEFAULT_DOMAIN,
        help="Domain used for DNS measurements"
    )

    parser.add_argument(
        "--expected-mtu",
        type=int,
        default=DEFAULT_EXPECTED_MTU,
        help="Expected Path MTU for diagnostic comparison"
    )

    parser.add_argument(
        "--simulate",
        action="store_true",
        help="Use simulated probe measurements for demonstration"
    )

    args = parser.parse_args()

    main(
        server_host=args.host,
        server_port=args.port,
        target=args.target,
        domain_name=args.domain,
        simulate=args.simulate,
        expected_mtu=args.expected_mtu
    )
