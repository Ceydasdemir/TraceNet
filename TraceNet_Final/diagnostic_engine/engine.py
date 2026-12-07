
from enum import Enum

from diagnostic_engine.rules import (
    HIGH_LATENCY_THRESHOLD_MS,
    PACKET_LOSS_THRESHOLD_PERCENT,
    DEFAULT_EXPECTED_MTU,
    check_gateway,
    check_dns,
    check_packet_loss,
    check_path_mtu,
    check_internet,
    check_dns_resolvers,
    check_high_latency
)


# Diagnostic Engine FSM states
class DiagnosticState(Enum):
    IDLE = "IDLE"
    VALIDATING_METRICS = "VALIDATING_METRICS"
    EVALUATING_RULES = "EVALUATING_RULES"
    IDENTIFYING_ROOT_CAUSE = "IDENTIFYING_ROOT_CAUSE"
    GENERATING_REPORT = "GENERATING_REPORT"
    COMPLETED = "COMPLETED"
    ERROR = "ERROR"


# Manage diagnostic state transitions.
class DiagnosticFSM:

    ALLOWED_TRANSITIONS = {
        DiagnosticState.IDLE: {
            DiagnosticState.VALIDATING_METRICS
        },
        DiagnosticState.VALIDATING_METRICS: {
            DiagnosticState.EVALUATING_RULES,
            DiagnosticState.ERROR
        },
        DiagnosticState.EVALUATING_RULES: {
            DiagnosticState.IDENTIFYING_ROOT_CAUSE,
            DiagnosticState.ERROR
        },
        DiagnosticState.IDENTIFYING_ROOT_CAUSE: {
            DiagnosticState.GENERATING_REPORT,
            DiagnosticState.ERROR
        },
        DiagnosticState.GENERATING_REPORT: {
            DiagnosticState.COMPLETED,
            DiagnosticState.ERROR
        },
        DiagnosticState.COMPLETED: set(),
        DiagnosticState.ERROR: set()
    }

    def __init__(self):
        self.state = DiagnosticState.IDLE
        self.history = [self.state.value]

    def transition(self, next_state):
        if next_state not in self.ALLOWED_TRANSITIONS[self.state]:
            raise ValueError(
                f"Invalid state transition: "
                f"{self.state.value} -> {next_state.value}"
            )

        self.state = next_state
        self.history.append(self.state.value)

    def run(self, metrics):
        try:
            self.transition(
                DiagnosticState.VALIDATING_METRICS
            )

            validate_metrics(metrics)

            self.transition(
                DiagnosticState.EVALUATING_RULES
            )

            detected_issues = _evaluate_rules(metrics)

            self.transition(
                DiagnosticState.IDENTIFYING_ROOT_CAUSE
            )

            root_cause = _select_root_cause(metrics)

            self.transition(
                DiagnosticState.GENERATING_REPORT
            )

            report = _build_report(
                metrics,
                detected_issues,
                root_cause
            )

            self.transition(
                DiagnosticState.COMPLETED
            )

            return report

        except Exception:
            if (
                DiagnosticState.ERROR
                in self.ALLOWED_TRANSITIONS[self.state]
            ):
                self.transition(DiagnosticState.ERROR)

            raise


# Evaluate the available network measurements.
def _evaluate_rules(metrics):
    results = []

    checks = [
        check_gateway,
        check_internet,
        check_dns,
        check_dns_resolvers,
        check_packet_loss,
        check_path_mtu,
        check_high_latency
    ]

    for check in checks:
        result = check(metrics)

        if result is not None:
            results.append(result)

    if not results:
        results.append("NO_ISSUE_DETECTED")

    return results


def diagnose_network(metrics):
    validate_metrics(metrics)

    return _evaluate_rules(metrics)


# Determine the most probable root cause.
def _select_root_cause(metrics):
    if metrics["gateway_reachable"] is False:
        return "POSSIBLE_LOCAL_GATEWAY_FAILURE"

    internet_reachable = metrics.get(
        "internet_reachable"
    )

    dns_success = metrics["dns_success"]
    packet_loss = metrics["packet_loss_percent"]

    high_packet_loss = (
        packet_loss > PACKET_LOSS_THRESHOLD_PERCENT
    )

    if internet_reachable is False:
        if high_packet_loss:
            return "POSSIBLE_NETWORK_PACKET_LOSS"

        return "POSSIBLE_INTERNET_CONNECTIVITY_FAILURE"

    if dns_success is False:
        resolver_issue = check_dns_resolvers(metrics)

        if high_packet_loss:
            return "POSSIBLE_NETWORK_PACKET_LOSS"

        if resolver_issue == "ALL_DNS_RESOLVERS_FAILED":
            return "POSSIBLE_DNS_CONNECTIVITY_FAILURE"

        if resolver_issue == "PARTIAL_DNS_FAILURE":
            return "POSSIBLE_DNS_RESOLVER_FAILURE"

        return "POSSIBLE_DNS_FAILURE"

    if high_packet_loss:
        return "HIGH_PACKET_LOSS"

    expected_mtu = metrics.get(
        "expected_mtu", DEFAULT_EXPECTED_MTU
    )

    path_mtu = metrics["path_mtu"]

    if path_mtu is not None and path_mtu < expected_mtu:
        return "POSSIBLE_PATH_MTU_CONSTRAINT"

    rtt_ms = metrics.get("rtt_ms")

    if rtt_ms is not None and rtt_ms > HIGH_LATENCY_THRESHOLD_MS:
        return "HIGH_NETWORK_LATENCY"

    return "NO_ISSUE_DETECTED"


def identify_root_cause(metrics):
    validate_metrics(metrics)

    return _select_root_cause(metrics)


# Validate measurement types and ranges.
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
        raise ValueError(
            "gateway_reachable must be a boolean"
        )

    if type(metrics["dns_success"]) is not bool:
        raise ValueError(
            "dns_success must be a boolean"
        )

    packet_loss = metrics["packet_loss_percent"]

    if (
        type(packet_loss) not in (int, float)
        or not 0 <= packet_loss <= 100
    ):
        raise ValueError(
            "packet_loss_percent must be between 0 and 100"
        )

    path_mtu = metrics["path_mtu"]

    # PMTU measurement may be unavailable even when
    # internet connectivity is working.
    if path_mtu is not None:
        if type(path_mtu) is not int or path_mtu <= 0:
            raise ValueError(
                "path_mtu must be a positive integer or None"
            )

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

        if not isinstance(resolver_results, dict):
            raise ValueError(
                "dns_resolver_results must be a dictionary"
            )

        for resolver, success in resolver_results.items():
            if not isinstance(resolver, str) or type(success) is not bool:
                raise ValueError(
                    "Invalid DNS resolver result"
                )

    for field in ("rtt_ms", "dns_response_time_ms"):
        if field in metrics:
            value = metrics[field]

            if value is not None:
                if (
                    type(value) not in (int, float)
                    or not 0 <= value < float("inf")
                ):
                    raise ValueError(
                        f"{field} must be a non-negative "
                        "finite number or None"
                    )

    return True


# Build the structured diagnostic report.
def _build_report(metrics, detected_issues, root_cause):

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
            f"Packet loss exceeds the configured "
            f"{PACKET_LOSS_THRESHOLD_PERCENT:g} percent threshold.",

        "POSSIBLE_PATH_MTU_CONSTRAINT":
            "The measured Path MTU is smaller than the "
            "configured expected MTU.",

        "HIGH_NETWORK_LATENCY":
            f"Average RTT exceeds the configured "
            f"{int(HIGH_LATENCY_THRESHOLD_MS)} ms threshold.",

        "NO_ISSUE_DETECTED":
            "No issue was detected by the configured "
            "diagnostic rules using the available measurements."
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

    if metrics["path_mtu"] is None:
        if (
            metrics["gateway_reachable"] is False
            or metrics.get("internet_reachable") is False
        ):
            warnings.append(
                "Path MTU could not be measured because "
                "the path is unreachable."
            )
        else:
            warnings.append(
                "Path MTU could not be measured. "
                "PMTU probing may be unsupported or filtered."
            )

    if metrics.get("rtt_ms") is None:
        warnings.append(
            "Network latency was not measured."
        )

    if not metrics.get("dns_resolver_results"):
        warnings.append(
            "Individual DNS resolver results are unavailable."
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


# Public diagnostic entry point.
# Each diagnostic request creates its own FSM instance.
def generate_diagnostic_report(metrics):
    fsm = DiagnosticFSM()

    return fsm.run(metrics)
