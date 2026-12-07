
# Default diagnostic thresholds
HIGH_LATENCY_THRESHOLD_MS = 100.0
PACKET_LOSS_THRESHOLD_PERCENT = 5.0
DEFAULT_EXPECTED_MTU = 1500


def check_gateway(metrics):
    if metrics.get("gateway_reachable") is False:
        return "GATEWAY_UNREACHABLE"

    return None


def check_dns(metrics):
    if metrics.get("dns_success") is False:
        return "DNS_FAILURE"

    return None


def check_packet_loss(metrics):
    packet_loss = metrics.get("packet_loss_percent")

    if packet_loss is None:
        return None

    if packet_loss > PACKET_LOSS_THRESHOLD_PERCENT:
        return "HIGH_PACKET_LOSS"

    return None


def check_path_mtu(metrics):
    path_mtu = metrics.get("path_mtu")
    expected_mtu = metrics.get(
        "expected_mtu", DEFAULT_EXPECTED_MTU
    )

    if path_mtu is None or expected_mtu is None:
        return None

    if path_mtu < expected_mtu:
        return "PATH_MTU_CONSTRAINT"

    return None


def check_internet(metrics):
    internet_reachable = metrics.get("internet_reachable")

    if internet_reachable is False:
        return "INTERNET_UNREACHABLE"

    return None


def check_dns_resolvers(metrics):
    resolver_results = metrics.get("dns_resolver_results")

    # Missing or empty results do not indicate DNS failure.
    if not resolver_results:
        return None

    successful = sum(
        1 for result in resolver_results.values()
        if result is True
    )

    if successful == 0:
        return "ALL_DNS_RESOLVERS_FAILED"

    if successful < len(resolver_results):
        return "PARTIAL_DNS_FAILURE"

    return None


def check_high_latency(metrics, threshold_ms=HIGH_LATENCY_THRESHOLD_MS):
    rtt_ms = metrics.get("rtt_ms")

    if rtt_ms is None:
        return None

    if rtt_ms > threshold_ms:
        return "HIGH_LATENCY"

    return None