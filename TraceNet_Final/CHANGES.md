# TraceNet – changes from Linux VM testing (Aysu, 27 Nov 2026)

Base: the merged project shared by the group. All unit tests pass
(`python3 -m unittest tests.test_<name>` for each test module).

## Changed files

| File | Change | Why |
|---|---|---|
| `main_linux.py` | `max_hops` 12 → 30 | 8.8.8.8 is 17–21 hops away; at 12 traceroute never reached it. |
| `main_linux.py` | `ping_count` 5 → 10 | Five pings cannot measure a 10% loss. |
| `main_linux.py` | Optional target argument: `sudo python3 main_linux.py 10.99.2.2` (default 8.8.8.8) | Needed for the MTU test topology. |
| `integration/collector.py` | `path_mtu = None` when the gateway or the target is unreachable | PMTUD cannot run without a path; the gateway-outage test used to stop with "Missing probe measurements". No value is invented; if both are reachable and PMTU is missing it still raises. |
| `diagnostic_engine/engine.py` | `validate_metrics` accepts `path_mtu = None` only in that case; MTU check skips None; adds warning "Path MTU could not be measured because the path is unreachable." | Same reason. |
| `diagnostic_engine/rules.py` | `check_path_mtu` returns None when `path_mtu` is None | Same reason. |
| `tests/test_integration.py` | 2 new tests (gateway down → `path_mtu` None; gateway outage → POSSIBLE_LOCAL_GATEWAY_FAILURE + warning) | Covers the new behaviour. |

## New file

`fault_tests.sh` – controlled fault injection (Linux VM only; refuses to run on
a physical machine). Run from the project folder:

    sudo bash fault_tests.sh              # all 7 scenarios
    sudo bash fault_tests.sh mtu loss     # selected scenarios

Scenarios: baseline, delay, loss, dns_block, gateway, mtu, mtu_blackhole.
For each it saves a .pcap, the program output and the network state
before / during / after under `~/captures/fault_<timestamp>/`, and restores
the network afterwards (also on Ctrl+C). Keep this file with LF line endings:
bash fails on Windows (CRLF) line endings.

## Open issues found in testing (not changed)

- Diagnostic Engine has no RTT/latency rule, so the delay scenario is not detected.
- `main_linux.py` sends metrics with `encode_metrics` (JSON); the proposal specifies
  TLV, and `encode_tlv_metrics` already exists in `protocol/tndp.py`.
- Gateway test (`ip route add blackhole default`) removes the default route, not the
  gateway: raw output shows "Gateway Reachable: True" while the diagnosis is
  POSSIBLE_LOCAL_GATEWAY_FAILURE. Describe it as "default route lost" in the report.
