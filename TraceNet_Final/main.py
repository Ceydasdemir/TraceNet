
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
    convert_probe_report,
    collect_metrics
)


def main():
    print("\n=== TraceNet Integrated Application ===")
    print("DNS Mode: LIVE")
    print("Probe Mode: SIMULATED")

    # Step 1: Simulated Probe Engine output
    # Real Probe measurements will be enabled on Linux.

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

    # Step 2: Collect LIVE DNS results and
    # merge them with simulated Probe results.

    metrics = collect_metrics(
        probe_report=probe_report,
        domain_name="google.com",
        resolver_list=["8.8.8.8", "1.1.1.1"],
        repeat_count=2
    )

    metrics["expected_mtu"] = 1500

    # Step 3: Display collected measurements.

    print("\n=== Integrated Network Metrics ===")

    for key, value in metrics.items():
        print(f"{key}: {value}")

    # Step 4: Encode the metrics in a TNDP message.

    metrics_payload = encode_metrics(metrics)

    metrics_message = create_message(
        RESP_METRIC_REPORT,
        metrics_payload
    )

    # Step 5: Parse the TNDP metrics message.

    received_header, received_payload = parse_message(
        metrics_message
    )

    assert received_header[2] == RESP_METRIC_REPORT

    received_metrics = decode_metrics(
        received_payload
    )

    assert received_metrics == metrics

    # Step 6: Run the Diagnostic Engine.

    diagnostic_result = generate_diagnostic_report(
        received_metrics
    )

    # Step 7: Encode the diagnosis in TNDP.

    result_payload = encode_metrics(diagnostic_result)

    result_message = create_message(
        RESP_ROOT_CAUSE_DIAGNOSIS,
        result_payload
    )

    # Step 8: Decode and verify the response.

    result_header, result_data = parse_message(
        result_message
    )

    decoded_result = decode_metrics(result_data)

    assert result_header[2] == RESP_ROOT_CAUSE_DIAGNOSIS
    assert decoded_result == diagnostic_result

    # Step 9: Display the final report.

    print("\n=== TraceNet Diagnostic Report ===")
    print("Status:", decoded_result["status"])
    print("Detected Issues:", decoded_result["detected_issues"])
    print("Possible Root Cause:", decoded_result["root_cause"])
    print("Severity:", decoded_result["severity"])
    print("Description:", decoded_result["description"])
    print("Warnings:", decoded_result["warnings"])

    print("Metrics Message Size:", len(metrics_message), "bytes")
    print("Diagnostic Response Size:", len(result_message), "bytes")

    print("\nTNDP Message Verification: PASSED")
    print("TraceNet Integrated Application: COMPLETED")


if __name__ == "__main__":
    main()
