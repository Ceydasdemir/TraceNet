
"""
TraceNet - Live Linux Integration

Runs real Ping, Traceroute, PMTUD and DNS measurements.
Requires Linux and raw socket privileges.
"""

import sys

from protocol.tndp import (
    create_message,
    parse_message,
    encode_metrics,
    decode_metrics,
    encode_tlv_metrics,
    decode_tlv_metrics,
    RESP_METRIC_REPORT,
    RESP_ROOT_CAUSE_DIAGNOSIS,
    ERR_PROBE_FAILED
)

from diagnostic_engine.engine import generate_diagnostic_report
from integration.collector import collect_metrics


def report_probe_failure(error_code, exc):
    """Report a probe failure as a TNDP ERR_PROBE_FAILED (0x0E) message,
    as defined in proposal section 4.1 (probe execution or privilege errors).
    Uses the same {"error_code", "message"} body as network/server.py."""

    error_message = create_message(
        ERR_PROBE_FAILED,
        encode_metrics({"error_code": error_code, "message": str(exc)})
    )

    header, payload = parse_message(error_message)
    error = decode_metrics(payload)

    assert header[2] == ERR_PROBE_FAILED

    print("\n=== TNDP Error Response (0x0E ERR_PROBE_FAILED) ===")
    print("Error Code:", error["error_code"])
    print("Message:", error["message"])
    print("Error Message Size:", len(error_message), "bytes")


def main():
    print("\n=== TraceNet Live Network Diagnostic ===")

    # Prevent Linux-specific imports on Windows.
    if not sys.platform.startswith("linux"):
        print("ERROR: Raw Socket Probe Engine requires Linux.")
        print("Use main.py for the Windows demo.")
        return

    from tracenet.probe.engine import ProbeEngine
    from tracenet.probe.netutil import ProbeError, ProbePrivilegeError

    # Optional target argument: sudo python3 main_linux.py 10.99.2.2
    target = sys.argv[1] if len(sys.argv) > 1 else "8.8.8.8"

    print("Probe Mode: LIVE")
    print("DNS Mode: LIVE")
    print("Target:", target)

    # Step 1: Run the real Probe Engine.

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

    print("\nCollecting Ping, Traceroute and PMTUD...")

    try:
        probe_report = probe_engine.collect(target)
    except ProbePrivilegeError as exc:
        # Raw sockets need root / CAP_NET_RAW (run with sudo).
        report_probe_failure("PRIVILEGE_ERROR", exc)
        return
    except (ProbeError, OSError) as exc:
        report_probe_failure("PROBE_FAILED", exc)
        return

    probe_data = probe_report.to_dict()

    # Step 2: Display Probe measurements.

    if probe_data["errors"]:
        print("\nProbe Engine Warnings:")
        for error in probe_data["errors"]:
            print("-", error)

    print("\n=== Raw Probe Results ===")
    print("Gateway:", probe_data["gateway"])

    if probe_data["gateway_ping"] is not None:
        print(
            "Gateway Reachable:",
            probe_data["gateway_ping"]["reachable"]
        )
    else:
        print("Gateway Reachability: NOT MEASURED")

    if probe_data["target_ping"] is not None:
        print(
            "Packet Loss:",
            probe_data["target_ping"]["loss_pct"],
            "%"
        )
        print(
            "Average RTT:",
            probe_data["target_ping"]["rtt_avg_ms"],
            "ms"
        )
    else:
        print("Target Ping: NOT MEASURED")

    if probe_data["pmtud"] is not None:
        print("Path MTU:", probe_data["pmtud"]["pmtu"])
    else:
        print("Path MTU: NOT MEASURED")

    if probe_data["traceroute"] is not None:
        print(
            "Traceroute Reached Target:",
            probe_data["traceroute"]["reached"]
        )
    else:
        print("Traceroute: NOT MEASURED")

    # Step 3: Merge real Probe and DNS measurements.

    print("\nCollecting LIVE DNS measurements...")

    try:
        metrics = collect_metrics(
            probe_report=probe_data,
            domain_name="google.com",
            resolver_list=["8.8.8.8", "1.1.1.1"],
            repeat_count=2
        )
    except (ValueError, TypeError, KeyError, OSError) as exc:
        print("\nIntegration failed:", exc)
        print("Required measurements may be unavailable.")
        print("No diagnostic result was generated.")
        return

    metrics["expected_mtu"] = 1500

    print("\n=== Integrated Network Metrics ===")
    for key, value in metrics.items():
        print(f"{key}: {value}")

    # Step 4: TNDP metrics message (Binary TLV).

    metrics_message = create_message(
        RESP_METRIC_REPORT,
        encode_tlv_metrics(metrics)
    )

    metrics_header, metrics_payload = parse_message(
        metrics_message
    )

    received_metrics = decode_tlv_metrics(metrics_payload)

    # encode_tlv_metrics omits None values; restore path_mtu=None when
    # connectivity failed so validate_metrics receives the required key.
    if (
        "path_mtu" not in received_metrics
        and (
            received_metrics.get("gateway_reachable") is False
            or received_metrics.get("internet_reachable") is False
        )
    ):
        received_metrics["path_mtu"] = None

    assert metrics_header[2] == RESP_METRIC_REPORT
    assert received_metrics["gateway_reachable"] == metrics["gateway_reachable"]
    assert received_metrics["dns_success"] == metrics["dns_success"]
    assert received_metrics["packet_loss_percent"] == round(
        metrics["packet_loss_percent"]
    )
    assert received_metrics["path_mtu"] == metrics["path_mtu"]

    # Step 5: Root-Cause Analysis.

    diagnostic_result = generate_diagnostic_report(
        received_metrics
    )

    # Step 6: TNDP diagnostic response.

    diagnostic_message = create_message(
        RESP_ROOT_CAUSE_DIAGNOSIS,
        encode_metrics(diagnostic_result)
    )

    result_header, result_payload = parse_message(
        diagnostic_message
    )

    decoded_result = decode_metrics(result_payload)

    assert result_header[2] == RESP_ROOT_CAUSE_DIAGNOSIS
    assert decoded_result == diagnostic_result

    # Step 7: Final diagnostic report.

    print("\n=== TraceNet Final Diagnostic Report ===")
    print("Status:", decoded_result["status"])
    print("Detected Issues:", decoded_result["detected_issues"])
    print("Root Cause:", decoded_result["root_cause"])
    print("Severity:", decoded_result["severity"])
    print("Description:", decoded_result["description"])
    print("Warnings:", decoded_result["warnings"])

    print("Metrics Message Size:", len(metrics_message), "bytes")
    print("Diagnostic Message Size:", len(diagnostic_message), "bytes")

    print("\nTNDP Message Verification: PASSED")
    print("TraceNet Live Diagnosis: COMPLETED")


if __name__ == "__main__":
    main()
