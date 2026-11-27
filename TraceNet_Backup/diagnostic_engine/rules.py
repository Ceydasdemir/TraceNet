
def check_gateway(metrics):
    if metrics["gateway_reachable"] is False:
        return "GATEWAY_UNREACHABLE"

    return None


def check_dns(metrics):
    if metrics["dns_success"] is False:
        return "DNS_FAILURE"

    return None


def check_packet_loss(metrics):
    packet_loss = metrics["packet_loss_percent"]

    if packet_loss > 5.0:
        return "HIGH_PACKET_LOSS"

    return None



def check_path_mtu(metrics):
    path_mtu = metrics["path_mtu"]
    expected_mtu = metrics.get("expected_mtu", 1500)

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

    if resolver_results is None:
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
