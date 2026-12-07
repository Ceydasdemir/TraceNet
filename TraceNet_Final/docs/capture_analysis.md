# TraceNet – Wireshark / .pcap Capture Analysis (Proposal Section 5.3)

Module: Raw Socket Probe Engine & Isolated Test Environment – Aysu Temizer (22297815)

## 1. Test setup

* Isolated Ubuntu 26.04.1 LTS (aarch64) VM `ubuntu-probe` in UTM (QEMU). Uplink `enp0s1`,
  default gateway `192.168.1.1`.
* `sudo bash fault_tests.sh` runs every scenario. For each one it does four things:
  1. saves the network state before, during and after the fault;
  2. records `tcpdump -i any 'icmp or udp'` into a `.pcap` while `main_linux.py` runs;
  3. for `delay` and `loss`, also runs a standalone 50-probe raw ICMP ping;
  4. removes the fault.

  `state_before == state_after` held for every scenario, so the VM was restored each time.
* MTU scenarios use a private test topology built with network namespaces:
  `VM (tn-h 10.99.1.1) --1500-- tn_r router (10.99.1.2 / 10.99.2.1) --MTU 1400-- tn_s (10.99.2.2)`.
* Main run: `captures/fault_20261206_171346`, recorded with the final code (TLV metric report,
  latency rule, diagnostic FSM). The earlier run `captures/fault_20261127_191245` (27 Nov code)
  is kept for comparison.
* Analysis tool: `tools/pcap_validate.py`. It is pure Python with no dependencies and reads the
  LINUX_SLL2 frames written by `tcpdump -i any`. It checks the fields listed in Section 5.3:

      python3 tools/pcap_validate.py --markdown captures/fault_20261206_171346/*.pcap
      python3 tools/pcap_validate.py captures/fault_20261206_171346/*.pcap      # full JSON

The same packets can be inspected in Wireshark with the display filters
`icmp contains "TRACENET"`, `udp contains "TRACENET"`, `icmp.type == 3 && icmp.code == 4` and `dns`.

## 2. Results per capture (run 6 Dec 2026)

| Capture | Frames | Checksums OK (IP/ICMP/UDP) | Echo req/rep (matched) | TRACENET payload | Traceroute probes / Time Exceeded / Port Unreach | ICMP 3/4 (Next-Hop MTU) | PMTUD probe sizes (DF=1) | DNS q/r (RFC 1035 ok) |
|---|---|---|---|---|---|---|---|---|
| 00_baseline.pcap | 156 | 156/75/81 | 17/16 (16) | 17/17 | 63 / 40 / 1 | 192.168.1.1: 1492 | 2 probes, 1500/1492 | 4/4 (4) |
| 01_delay.pcap | 260 | 260/185/75 | 67/65 (65) | 67/67 | 66 / 49 / 3 | 192.168.1.1: 1492 | 2 probes, 1500/1492 | 4/4 (4) |
| 02_loss.pcap | 233 | 233/155/78 | 59/57 (57) | 59/59 | 62 / 35 / 3 | 192.168.1.1: 1492 | 3 probes, 1500/1492 | 3/3 (3) |
| 03_dns_block.pcap | 139 | 139/76/63 | 17/16 (16) | 17/17 | 63 / 40 / 2 | 192.168.1.1: 1492 | 2 probes, 1500/1492 | 0/0 (0) |
| 04_gateway.pcap | 10 | 10/10/0 | 5/5 (5) | 5/5 | 0 / 0 / 0 | - | - | 0/0 (0) |
| 05_mtu.pcap | 75 | 75/54/21 | 21/18 (18) | 21/21 | 12 / 6 / 6 | 10.99.1.2: 1400 (×3) | 6 probes, 1500/1400 | 4/3 (4) |
| 06_mtu_blackhole.pcap | 142 | 142/114/28 | 66/36 (36) | 66/66 | 12 / 6 / 6 | - | 48 probes, 1500 … 1038 | 4/4 (4) |

**Checksums.** All 1015 IPv4 headers, 669 ICMP messages and 346 UDP datagrams carry valid
checksums. This includes the IPv4 headers TraceNet builds itself (IP_HDRINCL traceroute and
PMTUD probes) and the RFC 768 pseudo-header UDP checksums. No malformed packet was found.

**Echo payload.** Every Echo Request contains the 8-byte send timestamp, the `TRACENET`
signature and the `0x00, 0x01, …` padding. Every Echo Reply in the captures matches its
request by identifier and sequence number.

**TLV metric report.** `RESP_METRIC_REPORT` now uses binary TLV. Its size dropped from 273 bytes
(JSON, 27 Nov run) to **53 bytes** (TLV) for the same metrics. In the gateway scenario it is 39
bytes, because RTT is absent and the Path MTU is sent as a zero-length TLV.

## 3. Interpretation per scenario

| Scenario | Fault | TraceNet diagnosis (root cause / detected issues) | What the capture shows |
|---|---|---|---|
| baseline | none | POSSIBLE_PATH_MTU_CONSTRAINT / PATH_MTU_CONSTRAINT | RTT to 8.8.8.8 is 31 ms. The home router `192.168.1.1` returns ICMP Type 3 Code 4 with Next-Hop MTU **1492** for the 1500-byte DF probe (quoted length 1500, DF=1). This is the PPPoE limit of the real uplink, so the measurement is correct, not a false alarm. Traceroute sends 21 TTLs × 3 UDP probes and reaches 8.8.8.8 (Port Unreachable). |
| delay | `netem delay 150ms 30ms` | POSSIBLE_PATH_MTU_CONSTRAINT / PATH_MTU_CONSTRAINT, **HIGH_LATENCY** | Raw-socket RTT rose to **178.6 ms**. The standalone 50-probe ping gave avg 193.4 ms, jitter 17.2 ms. The wire RTTs in the pcap stay at about **35 ms**, the same as baseline. tcpdump timestamps outgoing packets after the qdisc, so the netem delay happens before the capture point and only the application sees it. HIGH_LATENCY (> 100 ms) is detected, but the root cause stays MTU (see note 3). |
| loss | `netem loss 10%` | POSSIBLE_PATH_MTU_CONSTRAINT / PATH_MTU_CONSTRAINT (loss **not** detected) | The 10 diagnostic pings to 8.8.8.8 all arrived (0 % loss), so the loss rule did not fire. The standalone 50-probe ping measured **16 % loss** (42/50). In the pcap, sequences 5, 8, 11, 21, 26, 35, 43 and 44 are **missing** rather than unanswered: netem drops them in the qdisc before the capture point. Gateway ping seq 5 and one DNS query were dropped the same way. See note 4. |
| dns_block | `iptables -A OUTPUT -p udp --dport 53 -j DROP` | POSSIBLE_DNS_CONNECTIVITY_FAILURE / DNS_FAILURE, ALL_DNS_RESOLVERS_FAILED, PATH_MTU_CONSTRAINT | **0 DNS packets** in the capture, because iptables OUTPUT drops them before the capture point. ICMP and the UDP traceroute (ports 33434+) still work: DNS fails while ICMP works, as the proposal expects. |
| gateway | `ip route add blackhole default` | POSSIBLE_LOCAL_GATEWAY_FAILURE / GATEWAY_UNREACHABLE, INTERNET_UNREACHABLE, DNS_FAILURE, ALL_DNS_RESOLVERS_FAILED, HIGH_PACKET_LOSS | Only the 5 gateway pings appear. All were answered via the on-link `192.168.1.1` host route. Pings to 8.8.8.8, traceroute and PMTUD fail locally in `sendto()` with EINVAL and never reach the wire. This test removes the **default route**, not the gateway itself (see note 2). |
| mtu | router link MTU 1400 | POSSIBLE_PATH_MTU_CONSTRAINT (PMTU 1400) | Three ICMP 3/4 messages from `10.99.1.2` with Next-Hop MTU **1400**, each quoting a 1500-byte DF=1 probe. There are three PMTUD runs: main_linux, standalone hdrincl and standalone sockopt. Each one goes 1500 → 1400 in 2 steps. |
| mtu_blackhole | as above + router drops ICMP "fragmentation-needed" | POSSIBLE_PATH_MTU_CONSTRAINT (PMTU 1400) | **No ICMP 3/4** reaches the host. PMTUD falls back to the RFC 4821-style probe search 1500 → 576 → 1038 → 1269 → 1384 → 1442 → 1413 → 1398 → 1405 → 1401 → 1399 → 1400. That is 12 steps × 3 runs = 48 large probes, all DF=1, and the search still finds 1400 bytes. The same sequence appears in the 27 Nov run and is checked in `tests/test_probe_logic.py`. |

## 4. Notes for the final report

1. **Capture point vs. fault point.** netem (delay, loss) and iptables OUTPUT act **before**
   the tcpdump capture point on egress. As a result, dropped packets are absent from the
   capture, and the injected delay is invisible in wire RTTs. The raw-socket measurements
   include both, so the two views complement each other.
2. **Gateway Outage test.** `ip route add blackhole default` makes every off-link destination
   unreachable while the gateway itself still answers. TraceNet sees the blackhole default
   route in `/proc/net/route` and reports POSSIBLE_LOCAL_GATEWAY_FAILURE, but the raw output
   still shows "Gateway Reachable: True". The report should call this a "default route lost"
   scenario.
3. **PPPoE MTU 1492 and rule priority.** With `expected_mtu = 1500`, every 8.8.8.8 scenario
   also reports PATH_MTU_CONSTRAINT. The Diagnostic Engine checks the MTU rule before the
   latency rule, so on this uplink the delay scenario's root cause is POSSIBLE_PATH_MTU_CONSTRAINT
   and HIGH_LATENCY appears only in the detected issues. Without the 1492 limit, the same RTT
   gives HIGH_NETWORK_LATENCY.
4. **Loss detection needs more samples.** The diagnosis uses 10 pings. At 10 % loss, the chance
   that none of 10 pings is lost is 0.9¹⁰ ≈ 35 %, which is what happened in this run. With 30
   pings the chance drops to about 4 %. The standalone 50-probe run shows that the loss is
   injected and measured correctly.

## 5. Wireshark screenshots (`docs/screenshots/`)

Screenshots 01–06 were taken in Wireshark from the 27 Nov captures (`captures/fault_20261127_191245`).
The packets TraceNet puts on the wire did not change after that run; the TLV metric report only
changed the in-process TNDP messages. So the same fields can be seen in the 6 Dec captures.

| File | Capture / display filter | What it shows (proposal 5.3) |
|---|---|---|
| `01_echo_request_reply.png` | `00_baseline.pcap`, `icmp.type == 8 or icmp.type == 0` | Raw ICMP Echo Request/Reply pairs to the gateway and 8.8.8.8, identifier/sequence matching, checksum `[correct]`, and the `TRACENET` payload with its `0x00, 0x01, …` padding in the hex view. |
| `02_traceroute_time_exceeded.png` | `00_baseline.pcap`, `icmp.type == 11` | Time Exceeded messages from successive routers. The quoted datagram is TraceNet's hand-built UDP probe: TTL 1, destination port 33434, IP identification = port, `TRACENET` payload. |
| `03_frag_needed_1492_baseline.png` | `00_baseline.pcap`, `icmp.type == 3 and icmp.code == 4` | ICMP Type 3 Code 4 from the home router with **MTU of next hop: 1492**, quoting the 1500-byte probe with the Don't Fragment flag set. |
| `04_dns_query_rfc1035.png` | `00_baseline.pcap`, `dns` | Hand-crafted RFC 1035 queries to 8.8.8.8 and 1.1.1.1: flags 0x0100 (RD=1), 1 question, `google.com` type A class IN. Each response is matched by transaction ID. |
| `05_pmtud_df_probes_1500.png` | `05_mtu.pcap`, `ip.flags.df == 1 and ip.len == 1500` | The 1500-byte PMTUD probes with DF=1 (three runs) and the Fragmentation Needed reply to each one. |
| `06_frag_needed_1400_mtu.png` | `05_mtu.pcap`, `icmp.type == 3 and icmp.code == 4` | Router `10.99.1.2` in the test topology reports **MTU of next hop: 1400** and quotes the original 1500-byte DF probe. |
| `07_err_probe_failed_and_tests.png` | Terminal in the VM (6 Dec) | `main_linux.py` without sudo returns a TNDP `ERR_PROBE_FAILED` (0x0E) message with `PRIVILEGE_ERROR`; all 175 unit tests pass in the VM. |
