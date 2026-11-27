
from protocol.tndp import (
    create_message,
    parse_message,
    encode_metrics,
    decode_metrics,
    RESP_METRIC_REPORT,
    RESP_ROOT_CAUSE_DIAGNOSIS
)

from diagnostic_engine.engine import generate_diagnostic_report


def main():
    # Step 1: Simulated network measurements
    metrics = {
        "gateway_reachable": True,
        "internet_reachable": True,
        "rtt_ms": 25.0,
        "packet_loss_percent": 10.0,
        "dns_success": False,
        "dns_response_time_ms": None,
        "dns_resolver_results": {
            "8.8.8.8": False,
            "1.1.1.1": False,
            "9.9.9.9": False
        },
        "path_mtu": 1400,
        "expected_mtu": 1500
    }

    # Step 2: Create the TNDP metrics message
    metrics_payload = encode_metrics(metrics)

    metrics_message = create_message(
        RESP_METRIC_REPORT,
        metrics_payload
    )

    # Step 3: Parse the TNDP metrics message
    received_header, received_payload = parse_message(
        metrics_message
    )

    received_metrics = decode_metrics(received_payload)

    # Step 4: Generate the diagnostic report
    diagnostic_result = generate_diagnostic_report(
        received_metrics
    )

    # Step 5: Create the TNDP diagnostic response
    result_payload = encode_metrics(diagnostic_result)

    result_message = create_message(
        RESP_ROOT_CAUSE_DIAGNOSIS,
        result_payload
    )

    # Step 6: Verify the diagnostic response
    result_header, result_data = parse_message(result_message)

    decoded_result = decode_metrics(result_data)

    assert result_header[2] == RESP_ROOT_CAUSE_DIAGNOSIS
    assert decoded_result == diagnostic_result

    # Step 7: Display the diagnostic report
    print("\n=== TraceNet Diagnostic Report ===")

    print("Metrics Message Type:", received_header[2])
    print("Status:", decoded_result["status"])
    print("Detected Issues:", decoded_result["detected_issues"])
    print("Possible Root Cause:", decoded_result["root_cause"])
    print("Severity:", decoded_result["severity"])
    print("Description:", decoded_result["description"])
    print("Warnings:", decoded_result["warnings"])
    print("Diagnostic Response Size:", len(result_message), "bytes")


if __name__ == "__main__":
    main()
