
from diagnostic_engine.rules import (
    check_gateway,
    check_dns,
    check_packet_loss,
    check_path_mtu,
    check_internet,
    check_dns_resolvers
)


def diagnose_network(metrics):
    validate_metrics(metrics)

    results = []

    checks = [
        check_gateway,
        check_internet,
        check_dns,
        check_dns_resolvers,
        check_packet_loss,
        check_path_mtu
    ]

    for check in checks:
        result = check(metrics)

        if result is not None:
            results.append(result)

    if not results:
        results.append("NO_ISSUE_DETECTED")

    return results


def identify_root_cause(metrics):
    validate_metrics(metrics)

    if metrics["gateway_reachable"] is False:
        return "POSSIBLE_LOCAL_GATEWAY_FAILURE"

    internet_reachable = metrics.get("internet_reachable")
    dns_success = metrics["dns_success"]
    packet_loss = metrics["packet_loss_percent"]

    if internet_reachable is False:
        if packet_loss > 5.0:
            return "POSSIBLE_NETWORK_PACKET_LOSS"

        return "POSSIBLE_INTERNET_CONNECTIVITY_FAILURE"

    if dns_success is False:
        resolver_issue = check_dns_resolvers(metrics)

        if packet_loss > 5.0:
            return "POSSIBLE_NETWORK_PACKET_LOSS"

        if resolver_issue == "ALL_DNS_RESOLVERS_FAILED":
            return "POSSIBLE_DNS_CONNECTIVITY_FAILURE"

        if resolver_issue == "PARTIAL_DNS_FAILURE":
            return "POSSIBLE_DNS_RESOLVER_FAILURE"

        return "POSSIBLE_DNS_FAILURE"

    if packet_loss > 5.0:
        return "HIGH_PACKET_LOSS"

    expected_mtu = metrics.get("expected_mtu", 1500)

    if metrics["path_mtu"] < expected_mtu:
        return "POSSIBLE_PATH_MTU_CONSTRAINT"

    return "NO_ISSUE_DETECTED"


def validate_metrics(metrics):
    if not isinstance(metrics, dict):
        raise TypeError("Metrics must be a dictionary")

    required_fields = {
        "gateway_reachable",
        "dns_success",
        "packet_loss_percent",
        "path_mtu"
    }

    missing_fields = required_fields - metrics.keys()

    if missing_fields:
        raise ValueError(
            f"Missing required metrics: {sorted(missing_fields)}"
        )

    if type(metrics["gateway_reachable"]) is not bool:
        raise ValueError("gateway_reachable must be a boolean")

    if type(metrics["dns_success"]) is not bool:
        raise ValueError("dns_success must be a boolean")

    packet_loss = metrics["packet_loss_percent"]

    if type(packet_loss) not in (int, float) or not 0 <= packet_loss <= 100:
        raise ValueError(
            "packet_loss_percent must be between 0 and 100"
        )

    path_mtu = metrics["path_mtu"]

    if type(path_mtu) is not int or path_mtu <= 0:
        raise ValueError("path_mtu must be a positive integer")

    if "internet_reachable" in metrics:
        if type(metrics["internet_reachable"]) is not bool:
            raise ValueError(
                "internet_reachable must be a boolean"
            )

    if "expected_mtu" in metrics:
        expected_mtu = metrics["expected_mtu"]

        if type(expected_mtu) is not int or expected_mtu <= 0:
            raise ValueError(
                "expected_mtu must be a positive integer"
            )

    if "dns_resolver_results" in metrics:
        resolver_results = metrics["dns_resolver_results"]

        if not isinstance(resolver_results, dict) or not resolver_results:
            raise ValueError(
                "dns_resolver_results must be a non-empty dictionary"
            )

        for resolver, success in resolver_results.items():
            if not isinstance(resolver, str) or type(success) is not bool:
                raise ValueError("Invalid DNS resolver result")

    for field in ("rtt_ms", "dns_response_time_ms"):
        if field in metrics:
            value = metrics[field]

            if value is not None:
                if type(value) not in (int, float) or not 0 <= value < float("inf"):
                    raise ValueError(
                        f"{field} must be a non-negative finite number or None"
                    )

    return True


def generate_diagnostic_report(metrics):
    validate_metrics(metrics)

    detected_issues = diagnose_network(metrics)
    root_cause = identify_root_cause(metrics)

    descriptions = {
        "POSSIBLE_LOCAL_GATEWAY_FAILURE":
            "The local gateway is unreachable. "
            "Check the local network connection and gateway.",

        "POSSIBLE_INTERNET_CONNECTIVITY_FAILURE":
            "The gateway is reachable, but the tested "
            "external IP address is unreachable.",

        "POSSIBLE_NETWORK_PACKET_LOSS":
            "High packet loss was detected. "
            "This may contribute to connectivity or DNS failures.",

        "POSSIBLE_DNS_CONNECTIVITY_FAILURE":
            "All tested DNS resolvers failed. "
            "DNS connectivity, blocking, or resolver issues "
            "should be investigated.",

        "POSSIBLE_DNS_RESOLVER_FAILURE":
            "Some tested DNS resolvers responded while "
            "others failed. Resolver-specific issues are possible.",

        "POSSIBLE_DNS_FAILURE":
            "DNS resolution failed. The available measurements "
            "are insufficient to identify the exact cause.",

        "HIGH_PACKET_LOSS":
            "Packet loss exceeds the configured 5 percent threshold.",

        "POSSIBLE_PATH_MTU_CONSTRAINT":
            "The measured Path MTU is smaller than the "
            "configured expected MTU.",

        "NO_ISSUE_DETECTED":
            "No issue was detected by the configured diagnostic rules."
    }

    if root_cause in (
        "POSSIBLE_LOCAL_GATEWAY_FAILURE",
        "POSSIBLE_INTERNET_CONNECTIVITY_FAILURE",
        "POSSIBLE_NETWORK_PACKET_LOSS",
        "HIGH_PACKET_LOSS"
    ):
        severity = "HIGH"
    elif root_cause == "NO_ISSUE_DETECTED":
        severity = "LOW"
    else:
        severity = "MEDIUM"

    warnings = []

    if "internet_reachable" not in metrics:
        warnings.append(
            "Internet reachability was not measured."
        )

    if metrics["dns_success"] is False:
        if metrics.get("dns_response_time_ms") is not None:
            warnings.append(
                "DNS failed, but a response time was provided. "
                "Verify the meaning of this measurement."
            )

    return {
        "status": "COMPLETED",
        "detected_issues": detected_issues,
        "root_cause": root_cause,
        "severity": severity,
        "description": descriptions[root_cause],
        "warnings": warnings
    }
