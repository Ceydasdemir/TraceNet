
from protocol.tndp import (
    create_message,
    parse_message,
    encode_metrics,
    decode_metrics,
    RESP_METRIC_REPORT,
    RESP_ROOT_CAUSE_DIAGNOSIS
)

from diagnostic_engine.engine import generate_diagnostic_report

from integration.collector import (
    convert_dns_report,
    convert_probe_report,
    merge_metrics
)


def main():
    print("\n=== TraceNet Integrated Demo ===")
    print("Mode: SIMULATED NETWORK MEASUREMENTS")

    # Step 1: Simulated DNS Engine output
    # This follows Ceyda's DNS report format.

    dns_report = [
        {
            "resolver": "8.8.8.8",
            "status": "OK",
            "avg_ms": 21.5
        },
        {
            "resolver": "1.1.1.1",
            "status": "OK",
            "avg_ms": 18.5
        },
        {
            "resolver": "9.9.9.9",
            "status": "TIMEOUT",
            "avg_ms": None
        }
    ]

    # Step 2: Simulated Probe Engine output
    # This follows Aysu's ProbeReport.to_dict() format.

    probe_report = {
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

    # Step 3: Convert module-specific results
    # into TraceNet's common metrics format.

    dns_metrics = convert_dns_report(dns_report)

    probe_metrics = convert_probe_report(probe_report)

    # Step 4: Merge and validate all measurements.

    metrics = merge_metrics(
        probe_metrics,
        dns_metrics
    )

    metrics["expected_mtu"] = 1500

    print("\n=== Integrated Network Metrics ===")

    for key, value in metrics.items():
        print(f"{key}: {value}")

    # Step 5: Create the TNDP metrics message.

    metrics_payload = encode_metrics(metrics)

    metrics_message = create_message(
        RESP_METRIC_REPORT,
        metrics_payload
    )

    # Step 6: Parse the received TNDP metrics message.

    received_header, received_payload = parse_message(
        metrics_message
    )

    assert received_header[2] == RESP_METRIC_REPORT

    received_metrics = decode_metrics(
        received_payload
    )

    assert received_metrics == metrics

    # Step 7: Run Rule-Based Root-Cause Diagnosis.

    diagnostic_result = generate_diagnostic_report(
        received_metrics
    )

    # Step 8: Create the TNDP diagnostic response.

    result_payload = encode_metrics(
        diagnostic_result
    )

    result_message = create_message(
        RESP_ROOT_CAUSE_DIAGNOSIS,
        result_payload
    )

    # Step 9: Parse and verify the diagnostic response.

    result_header, result_data = parse_message(
        result_message
    )

    decoded_result = decode_metrics(result_data)

    assert result_header[2] == RESP_ROOT_CAUSE_DIAGNOSIS
    assert decoded_result == diagnostic_result

    # Step 10: Display the final diagnostic report.

    print("\n=== TraceNet Diagnostic Report ===")

    print("Metrics Message Type:", received_header[2])
    print("Status:", decoded_result["status"])
    print("Detected Issues:", decoded_result["detected_issues"])
    print("Possible Root Cause:", decoded_result["root_cause"])
    print("Severity:", decoded_result["severity"])
    print("Description:", decoded_result["description"])
    print("Warnings:", decoded_result["warnings"])

    print(
        "Metrics Message Size:",
        len(metrics_message),
        "bytes"
    )

    print(
        "Diagnostic Response Size:",
        len(result_message),
        "bytes"
    )

    print("\nTNDP Message Verification: PASSED")
    print("TraceNet Integrated Demo: COMPLETED")


if __name__ == "__main__":
    main()
