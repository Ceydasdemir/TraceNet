# TraceNet – changes from proposal & code alignment (3 Dec 2026)

Base: `CHANGES.md` (27 Nov 2026). All unit tests pass
(`python -m unittest discover -s tests`).

## Changed files

| File | Change | Why |
|---|---|---|
| `diagnostic_engine/rules.py` | Added `HIGH_LATENCY_THRESHOLD_MS = 100.0` and `check_high_latency(metrics, threshold_ms=100.0)` | Resolves the open issue in `CHANGES.md`: the Diagnostic Engine previously had no RTT/latency rule, so the `netem delay 150ms 30ms` scenario was not detected. |
| `diagnostic_engine/engine.py` | Integrated `check_high_latency` into `diagnose_network`, added `HIGH_NETWORK_LATENCY` root cause (after `POSSIBLE_PATH_MTU_CONSTRAINT`) in `identify_root_cause`, and added its description (`MEDIUM` severity) in `generate_diagnostic_report`. | Produces `HIGH_LATENCY` / `HIGH_NETWORK_LATENCY` when `rtt_ms > 100.0` without changing existing priority order for gateway, internet, DNS, packet loss, or PMTU failures. |
| `main_linux.py` | Switched `RESP_METRIC_REPORT` from JSON (`encode_metrics` / `decode_metrics`) to Binary TLV (`encode_tlv_metrics` / `decode_tlv_metrics`), restoring `path_mtu = None` when connectivity failed and updating assertions for rounded TLV integers. | Aligns `main_linux.py` with the proposal's TNDP Binary TLV specification and with `network/client.py` + `network/server.py` (resolving the second open issue in `CHANGES.md`). |
| `dns_engine/dns_engine.py` | Extracted `_error_result(resolver_ip, status, rtt_ms=None)` helper and replaced 6 repeated error return dicts in `query_resolver`. | Simplifies `query_resolver` error handling without changing behavior or public API. |
| `tests/test_diagnostics.py` | Added `test_high_latency_rule` and `test_root_cause_high_network_latency`. | Verifies `check_high_latency`, `diagnose_network`, and `identify_root_cause` for normal, `None`, and > 100 ms RTT values. |
| `tests/test_reporting.py` | Added `test_high_latency_report`. | Verifies `generate_diagnostic_report` returns `HIGH_NETWORK_LATENCY` with `MEDIUM` severity. |

## Proposal (`Group18_TraceNet.docx`) alignment notes

The code in `protocol/tndp.py` was kept intact (to preserve `network/client.py`, `network/server.py`, and `tests/test_tndp.py`). Update the following items in `Group18_TraceNet.docx` before final submission so the document matches the implementation:

1. **TLV Header Length (Section 4.2):** Change `Length (2 Bytes)` to `Length (1 Byte)` (`TLV_HEADER_FORMAT = "!BB"`, 2-byte TLV header).
2. **Message Type Name (Section 4.1):** Update `0x03 = RESP_DIAGNOSIS_RESULT` to `0x03 = RESP_ROOT_CAUSE_DIAGNOSIS`.
3. **TLV Type List (Section 4.2):** Document the 5 additional TLVs implemented in `protocol/tndp.py`: `0x14` (`gateway_reachable`), `0x15` (`dns_success`), `0x16` (`internet_reachable`), `0x17` (`expected_mtu`), `0x18` (`dns_resolver_results`).
4. **Gateway Outage Test (Section 5.2):** Describe `ip route add blackhole default` as **default route lost** rather than physical gateway unreachable.
5. **PMTU Black-Hole Fallback (Section 5.1):** Mention the RFC 4821-style binary search fallback already implemented in `tracenet/probe/pmtud.py` and tested via `fault_tests.sh`.
