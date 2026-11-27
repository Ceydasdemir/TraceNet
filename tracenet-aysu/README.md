# TraceNet – Raw Socket Probe Engine & Isolated Test Environment

**CSE499 Computer Networks Project – Group 18 – TraceNet**
**Module owner:** Aysu Temizer (22297815)

This folder is the individual part of TraceNet assigned to Aysu Temizer in
section 6 of the proposal:

> *Implements Raw Socket ICMP Echo Request/Reply probing and raw UDP Traceroute
> (SOCK_RAW, CAP_NET_RAW). Develops dynamic Path MTU Discovery via ICMP Type 3
> Code 4 parsing. Configures isolated Linux VM sandbox for netem fault
> injection and Wireshark .pcap capture validation.*

## 1. Scope: what this module does and does not do

| In this module (Aysu Temizer) | Done by teammates, **not** here |
|---|---|
| Raw ICMP Echo Request/Reply prober (RTT, loss, jitter, TTL) | TNDP header / TLV encoding and decoding (E. E. Çelik) |
| Raw UDP traceroute (own IP + UDP headers via `IPPROTO_RAW`) and ICMP traceroute | State machine and rule-based root-cause diagnosis (E. E. Çelik) |
| Path MTU Discovery: DF bit, ICMP Type 3 Code 4, Next-Hop MTU | RFC 1035 DNS query builder and multi-resolver benchmark (C. Daşdemir) |
| Isolated sandbox: VM provisioning, namespace lab, netem/iptables fault injection | |
| `.pcap` capture scripts and an offline pcap checksum validator | |

The module stops at a clean hand-off point (section 6): it returns measured
values. Other modules turn them into TNDP messages and diagnoses.

**No OS utilities are used.** There is no `os.system`, no `subprocess` and no
call to `ping` or `traceroute` anywhere in `tracenet/probe/`. Interface MTU and
addresses come from `ioctl()` on sockets. Routes come from `/proc/net/route`.
Shell commands appear only in the lab and VM scripts, which set up the test
environment.

## 2. Layout

```
tracenet/probe/
  packets.py     IPv4 / ICMP / UDP build + parse, RFC 1071 checksum, quoted-datagram parsing
  netutil.py     raw socket creation, privilege check, receive loop, interface MTU (ioctl), routes
  ping.py        IcmpEchoProber   – raw ICMP Echo Request/Reply
  traceroute.py  Traceroute       – raw UDP (IP_HDRINCL) or ICMP traceroute
  pmtud.py       PathMtuDiscovery – DF + ICMP 3/4 PMTUD with black-hole fallback
  results.py     result dataclasses, JSON view, TNDP metric mapping
  engine.py      ProbeEngine      – runs everything, returns ProbeReport
  __main__.py    command line interface
lab/
  setup_lab.sh / teardown_lab.sh   4-namespace test network (client, r1, r2, server)
  faults.sh                        proposal 5.2 fault scenarios (apply / clear / status)
  capture.sh                       tcpdump .pcap recording around a command
  run_test_matrix.sh               every test case + captures + results in one go
vm/Vagrantfile, vm/provision.sh    the isolated Ubuntu sandbox VM
tools/pcap_check.py                offline pcap validation (checksums, DF, 3/4, padding)
tests/test_packets.py              16 unit tests (no root)
tests/test_lab.py                  10 integration tests against the namespace lab (root)
captures/  results/                output of run_test_matrix.sh (sample run included)
```

Requirements: Linux, Python ≥ 3.8 (standard library only), root or
`CAP_NET_RAW`. The lab needs `iproute2`, `iptables` and `tcpdump`.

## 3. Quick start

```bash
# inside the sandbox VM (see section 7)
cd ~/tracenet-probe
sudo python3 -m tracenet.probe ping   8.8.8.8 -c 10
sudo python3 -m tracenet.probe trace  8.8.8.8            # --icmp for ICMP mode
sudo python3 -m tracenet.probe pmtud  8.8.8.8            # --mode sockopt
sudo python3 -m tracenet.probe report 8.8.8.8 --json     # everything, as JSON
```

Common options: `-W/--timeout` sets the per-probe timeout. `--json` prints JSON.
`--json-out FILE` also saves the JSON to a file. Run `-h` on any sub-command to
see all of its options.

The fully reproducible way to test is the namespace lab:

```bash
sudo lab/setup_lab.sh
sudo lab/run_test_matrix.sh        # -> captures/*.pcap, results/*.json|txt
sudo python3 -m unittest discover -s tests -v
sudo lab/teardown_lab.sh
```

## 4. How each part works

### 4.1 Raw ICMP Echo probing (`ping.py`)
* `socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)` is used. The kernel adds only the
  IP header. The ICMP header and checksum are built by `packets.py`.
* Echo Request (type 8): the identifier is the PID mixed with random bits, and
  the sequence number goes 1…N. The payload is an 8-byte send timestamp,
  then `"TRACENET"`, then the padding `00 01 02 …`.
* A raw ICMP socket receives a copy of **every** ICMP packet the host gets.
  Each reply is therefore filtered. The checksum must be valid. An Echo Reply
  (type 0) must come from the target and carry our identifier. An ICMP error
  (type 3 or 11) must quote our own Echo Request: same destination, same
  id/seq.
* Output: sent, received, loss %, RTT min/avg/max/mdev, jitter (mean
  difference between consecutive RTTs), reply TTL, any ICMP errors, and
  `sendto` errno names. For example, `EINVAL` means a blackhole route.

### 4.2 Raw UDP traceroute (`traceroute.py`)
* Probes are sent on `socket(AF_INET, SOCK_RAW, IPPROTO_RAW)`, which implies
  `IP_HDRINCL`. The module writes the **whole IPv4 header** itself (TTL = hop
  number, ID = probe port, protocol 17) and the **UDP header** with the RFC 768
  pseudo-header checksum.
* Each probe uses its own destination port, starting at 33434 and counting up.
  ICMP errors carry the original IP header plus 8 bytes of it (RFC 792). From
  those, the quoted UDP source and destination ports identify exactly which
  probe the reply belongs to.
* A router whose TTL reaches 0 sends Time Exceeded (11/0). The destination
  sends Port Unreachable (3/3), which ends the trace. Other unreachable codes
  are shown as `!H`, `!N`, `!X` or `!F` and stop the trace.
* ICMP mode (`--icmp`) sends Echo Requests with an increasing `IP_TTL`. The
  destination answers with an Echo Reply. Use it when high UDP ports are
  filtered.
* The probes for one hop are sent together. The trace stops on reaching the
  destination, on an unreachable code, after `max_hops`, or after 6 silent
  hops in a row.

### 4.3 Path MTU Discovery (`pmtud.py`)
* A probe is an Echo Request padded to an exact IPv4 total length with
  **DF = 1**. There are two ways to set the bit:
  * `--mode hdrincl` (default): we build the IP header and set the DF bit
    (`0x4000`) ourselves.
  * `--mode sockopt`: `setsockopt(IP_MTU_DISCOVER, IP_PMTUDISC_PROBE)` makes
    the kernel set DF.
  Both modes use `IP_PMTUDISC_PROBE`. Without it, the kernel's PMTU cache
  (filled by earlier ICMP messages) would cap or fragment the probes, so
  repeated runs would not be independent.
* The first probe uses the MTU of the outgoing interface, read with the
  `SIOCGIFMTU` ioctl (usually 1500).
* What happens after each probe:
  * **Echo Reply**: this size fits.
  * **ICMP 3/4**: bytes 6–7 hold the Next-Hop MTU (RFC 1191). Retry at exactly
    that size. If the value is 0 (an old router), step down the RFC 1191
    plateau table instead.
  * **`EMSGSIZE`**: the probe is larger than our own interface MTU.
  * **Timeout** (each size is tried twice, so random loss is not mistaken for
    an MTU limit): the path may be an *ICMP black hole*. First check that a
    576-byte probe gets through. Then binary-search between the largest size
    that worked and the smallest that failed (the idea of RFC 4821). The
    result is flagged `icmp_black_hole_suspected`.
* The search stops when the largest working size is exactly one byte below
  the smallest failing size. The result includes the PMTU, the method used,
  the bottleneck router and every step.

## 5. Hand-off interface for the other TraceNet modules

```python
from tracenet.probe import ProbeEngine, ProbePrivilegeError

try:
    report = ProbeEngine(ping_count=10).collect("8.8.8.8")
except ProbePrivilegeError:
    ...                                   # -> TNDP ERR_PROBE_FAILED (0x0E)

report.tndp_metrics()   # {0x10: avg RTT ms (int), 0x11: loss % (int), 0x12: PMTU bytes}
report.to_dict()        # full telemetry for the diagnostic engine
```

`to_dict()` contains the extra data the diagnostic rules need. This includes
`default_routes` and `default_route_blackholed`, the gateway and its ping
result, the target ping with `send_errors` and `icmp_errors`, the traceroute
hops with `last_responding_hop`, and the PMTUD result with
`icmp_black_hole_suspected`.

> Note for the team: TLV 0x10 carries RTT as an integer number of
> milliseconds, as section 4.2 of the proposal says. On a LAN or in the lab the
> RTT is below 1 ms, so it rounds to `0`. The full float value stays available
> in `to_dict()`. If finer resolution is wanted, the TNDP spec could carry
> microseconds.

## 6. Tests and results (proposal section 5)

The whole matrix was run in the namespace lab. Its output is in `results/` and
`captures/`.

| # | Proposal test | Fault command | Result measured by this module |
|---|---|---|---|
| 01 | Full probe report | – | gateway 0 % loss, target 0 % loss, 3 hops, PMTU 1400 |
| 03 | UDP traceroute | – | 10.18.1.1 → 10.18.2.2 → 10.18.3.2 (Port Unreachable) |
| 04 | ICMP traceroute | – | same 3 hops, Echo Reply at hop 3 |
| 05 | 5.1 PMTUD (own IP header) | bottleneck link MTU 1400 | 1500 → ICMP 3/4 "MTU 1400" from r2 → 1400 OK ⇒ **PMTU 1400** |
| 06 | 5.1 PMTUD (`IP_MTU_DISCOVER`) | same | **PMTU 1400**, same 2 steps |
| 07 | 5.1 PMTUD, lower bottleneck | `faults.sh apply mtu --value 1280` | **PMTU 1280** |
| 08 | PMTUD black hole | r2 drops ICMP 3/4 (`icmp-filter`) | timeouts → binary search ⇒ **PMTU 1400** in 12 probes, black hole flagged |
| 09 | 5.2 Packet loss 10 % | `netem loss 10%` (iptables fallback here) | 200 sent, 182 received ⇒ **9.0 % loss** |
| 10 | 5.2 Latency 150 ms ± 30 ms | `netem delay 150ms 30ms` | **skipped here** – no `sch_netem` in this kernel; runs in the Ubuntu VM |
| 11 | 5.2 DNS port 53 block | `iptables -A OUTPUT -p udp --dport 53 -j DROP` | UDP/53 blocked (EPERM, counter 1), **ICMP still 0 % loss** |
| 12 | 5.2 Gateway outage | `ip route add blackhole default` | `default_route_blackholed=true`, target `sendto` → `EINVAL`, 100 % loss |

`tools/pcap_check.py captures/*.pcap` found **no IP, ICMP or UDP checksum
errors and no padding errors** in any TraceNet packet. It also confirmed the DF
flag on the 1500/1400/1280-byte probes, the Next-Hop MTU inside each ICMP 3/4
message, and the TTL 1/2/3 traceroute probes. The full output is in
`results/pcap_check.txt`.

**Not tested here:** the sample run comes from a cloud container. That
container has no `sch_netem`, and its egress firewall blocks ICMP to the
Internet. So the latency test and the probes against real public targets
(8.8.8.8, 1.1.1.1) still have to be run once inside the Ubuntu VM.

### Useful Wireshark display filters
```
icmp contains "TRACENET" || udp contains "TRACENET"     all TraceNet probes and replies
icmp.type == 3 && icmp.code == 4                         Fragmentation Needed (see "MTU of next hop")
ip.flags.df == 1 && icmp.type == 8                       PMTUD probes (check ip.len)
icmp.type == 11                                          traceroute Time Exceeded
udp.dstport >= 33434 && udp.dstport <= 33534             UDP traceroute probes
```
Enable *Validate IPv4/ICMP/UDP checksum* (protocol preferences) to check the
checksums in the GUI too.

## 7. Isolated sandbox

**VM (required by the proposal):** run `cd vm && vagrant up && vagrant ssh`.
This builds an Ubuntu 22.04 VirtualBox VM with python3, iproute2, iptables,
tcpdump, tshark and the `sch_netem` module. Any other Ubuntu VM also works:
run `sudo bash vm/provision.sh` in it. Every `faults.sh` command runs **only
inside the VM**.

**Namespace lab (inside the VM):** this gives a deterministic network with
real routers, so traceroute and PMTUD can be tested without the Internet.

```
tn_client 10.18.1.2 ── r1 10.18.1.1|10.18.2.1 ── r2 10.18.2.2|10.18.3.1 ══ tn_server 10.18.3.2
            eth0, MTU 1500                                   bottleneck MTU 1400
```

```bash
sudo lab/faults.sh apply latency --lab        # or: loss, dns-block, gateway-blackhole, icmp-filter, mtu
sudo lab/faults.sh status --lab
sudo lab/faults.sh clear all --lab
sudo lab/capture.sh my_test --lab -- python3 -m tracenet.probe ping 10.18.3.2
```

Without `--lab`, the same scenarios run on the VM's real default interface,
for example `sudo lab/faults.sh apply latency`. Use this to test against
Internet targets.
