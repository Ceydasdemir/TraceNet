
"""
TraceNet Integration Layer

Connects the DNS Engine and Raw Socket Probe Engine
to the Rule-Based Diagnostic Engine.

Probe reports are accepted as dictionaries so that
Linux-specific probe modules do not need to be
imported on Windows.
"""

from dns_engine.dns_engine import build_dns_report
from diagnostic_engine.engine import validate_metrics


def convert_dns_report(dns_report):
    """
    Convert DNS benchmark results into diagnostic metrics.
    """

    if not isinstance(dns_report, list) or not dns_report:
        raise ValueError("DNS report must be a non-empty list")

    resolver_results = {}
    successful_response_times = []

    for result in dns_report:
        if not isinstance(result, dict):
            raise ValueError(
                "Each DNS result must be a dictionary"
            )

        resolver = result["resolver"]
        status = result["status"]
        avg_ms = result["avg_ms"]

        success = status == "OK"

        resolver_results[resolver] = success

        if success and avg_ms is not None:
            successful_response_times.append(avg_ms)

    dns_success = any(resolver_results.values())

    if successful_response_times:
        dns_response_time = (
            sum(successful_response_times)
            / len(successful_response_times)
        )
    else:
        dns_response_time = None

    return {
        "dns_success": dns_success,
        "dns_resolver_results": resolver_results,
        "dns_response_time_ms": dns_response_time
    }


def convert_probe_report(probe_report):
    """
    Convert ProbeReport into diagnostic metrics.

    Accepts:
      - A dictionary produced by ProbeReport.to_dict()
      - A ProbeReport object with a to_dict() method

    Does not import Linux-specific probe modules.
    """

    if not isinstance(probe_report, dict):
        if callable(getattr(probe_report, "to_dict", None)):
            probe_report = probe_report.to_dict()
        else:
            raise TypeError(
                "Probe report must be a dictionary "
                "or an object with to_dict()"
            )

    if not isinstance(probe_report, dict):
        raise TypeError(
            "ProbeReport.to_dict() must return a dictionary"
        )

    metrics = {}
    missing = []

    # 1. Gateway reachability

    if probe_report.get("default_route_blackholed") is True:
        metrics["gateway_reachable"] = False

    else:
        gateway_ping = probe_report.get("gateway_ping")

        if isinstance(gateway_ping, dict):
            if type(gateway_ping.get("reachable")) is bool:
                metrics["gateway_reachable"] = (
                    gateway_ping["reachable"]
                )
            else:
                missing.append("gateway_reachable")
        else:
            missing.append("gateway_reachable")

    # 2. Target reachability, packet loss and RTT

    target_ping = probe_report.get("target_ping")

    if isinstance(target_ping, dict) and (
        type(target_ping.get("sent")) is int
        and target_ping["sent"] > 0
    ):
        if type(target_ping.get("reachable")) is bool:
            metrics["internet_reachable"] = (
                target_ping["reachable"]
            )

        loss_pct = target_ping.get("loss_pct")

        if type(loss_pct) in (int, float):
            metrics["packet_loss_percent"] = loss_pct
        else:
            missing.append("packet_loss_percent")

        rtt_ms = target_ping.get("rtt_avg_ms")

        if rtt_ms is not None:
            metrics["rtt_ms"] = rtt_ms

    else:
        missing.append("packet_loss_percent")

    # 3. Path MTU

    pmtud = probe_report.get("pmtud")

    path_mtu = (
        pmtud.get("pmtu")
        if isinstance(pmtud, dict)
        else None
    )

    if type(path_mtu) is int and path_mtu > 0:
        metrics["path_mtu"] = path_mtu

    elif path_mtu is None:
        # PMTU probing may fail even when connectivity works.
        # Preserve unavailable measurements without inventing
        # values, allowing diagnostic analysis to continue.
        metrics["path_mtu"] = None

    else:
        raise ValueError("Invalid Path MTU measurement")

    # Required probe measurements must be available.
    # Never invent missing network measurements.

    if missing:
        raise ValueError(
            "Missing probe measurements: "
            + ", ".join(sorted(set(missing)))
        )

    return metrics


def merge_metrics(probe_metrics, dns_metrics):
    """
    Merge Probe Engine and DNS Engine metrics.
    """

    if not isinstance(probe_metrics, dict):
        raise TypeError(
            "Probe metrics must be a dictionary"
        )

    if not isinstance(dns_metrics, dict):
        raise TypeError(
            "DNS metrics must be a dictionary"
        )

    metrics = probe_metrics.copy()

    metrics.update(dns_metrics)

    validate_metrics(metrics)

    return metrics


def collect_metrics(
    probe_report,
    domain_name="google.com",
    resolver_list=None,
    repeat_count=5
):
    """
    Run DNS measurements and combine their results
    with an existing ProbeReport.

    The Probe Engine must be run separately on Linux.
    """

    if resolver_list is None:
        resolver_list = [
            "8.8.8.8",
            "1.1.1.1",
            "9.9.9.9"
        ]

    probe_metrics = convert_probe_report(probe_report)

    dns_report = build_dns_report(
        domain_name,
        resolver_list,
        repeat_count
    )

    dns_metrics = convert_dns_report(dns_report)

    return merge_metrics(
        probe_metrics,
        dns_metrics
    )
