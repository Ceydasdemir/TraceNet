# TraceNet – Probe Engine tests, error message and capture analysis (Aysu, 6 Dec 2026)

Base: `CHANGES_2.md` (3 Dec 2026). All tests pass:
`python -m unittest discover -s tests` → 175 tests (60 of them new).
The new probe tests need no root and also run on Windows/macOS.

## New files

| File | Content |
|---|---|
| `tests/test_probe_packets.py` | 34 tests: RFC 1071 checksum, IPv4 header build/parse (DF bit, total length), ICMP Echo, ICMP 3/4 Next-Hop MTU + quoted datagram, Time Exceeded quoting UDP ports, UDP pseudo-header checksum, RFC 1191 plateaus, ping/traceroute/PMTU result statistics, `tndp_metrics()`, `/proc/net/route` parsing incl. blackhole default route, and a contract test `ProbeReport.to_dict()` → `integration.collector.convert_probe_report()`. |
| `tests/test_probe_logic.py` | 26 tests with fake raw sockets: ping (loss, foreign replies, bad checksums, EINVAL send error, ICMP error quoting our request), UDP/ICMP traceroute (TTL ladder, ports 33434+, silent hops, max hops, no route), PMTUD (no bottleneck, ICMP 3/4 → 1400, PPPoE 1492, Next-Hop MTU 0 → plateaus, ICMP black hole, unreachable target, EMSGSIZE, DF bit), ProbeEngine (privilege error, failed step). The PMTUD tests replay the exact probe sequences recorded in `05_mtu` and `06_mtu_blackhole`. |
| `tools/pcap_validate.py` | Capture validator (moved into the project). The `--markdown` option prints the summary table. |
| `docs/capture_analysis.md` | Proposal 5.3 write-up: per-capture checks and interpretation of every fault scenario. |
| `captures/fault_20261206_171346/` | Full 7-scenario VM run with the final code (TLV metric report, latency rule, FSM): .pcap files, program outputs, network states before/during/after. Proposal 5.3: traces are submitted with the deliverables. |
| `captures/fault_20261127_191245/` | Earlier run (27 Nov code), kept for comparison. |

## Changed files

| File | Change | Why |
|---|---|---|
| `main_linux.py` | A probe failure now produces a TNDP `ERR_PROBE_FAILED` (0x0E) message (`PRIVILEGE_ERROR` without sudo, otherwise `PROBE_FAILED`), with the same `{error_code, message}` body as `network/server.py`. | Proposal 4.1 defines 0x0E for probe and privilege errors. Before this change only a plain text line was printed. |
| `tracenet/probe/netutil.py` | `fcntl` is imported inside `_ifreq()` instead of at the top. | `fcntl` does not exist on Windows, so the probe package (and its tests) could not even be imported there. No behaviour change on Linux. |
| `tracenet/probe/packets.py` | Docstring points to the real test file. | It referred to a `tests/test_packets.py` that did not exist. |

## Open points for the group (from the 6 Dec VM run)

On the test VM the uplink is PPPoE (Path MTU 1492). `identify_root_cause` checks the MTU rule
before the latency rule, so the `netem delay` scenario still gives POSSIBLE_PATH_MTU_CONSTRAINT
as the root cause; HIGH_LATENCY appears only in `detected_issues`. Options: move the latency
check before the MTU check, or explain the behaviour in the report.

The diagnosis uses 10 pings (`ping_count=10` in `main_linux.py`). In the 6 Dec run these 10
pings saw 0 % loss under `netem loss 10%` (the chance of that is about 35 %), while the
standalone 50-probe ping measured 16 %. Raising `ping_count` to 30 lowers that chance to
about 4 % and adds about 4 s to each run.
