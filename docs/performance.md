# Performance

Concord is measured against upstream mihomo (and against `sing-box` or SFA on TUN paths), both acting as the client in
front of the same proxy server, starting with five representative cases: `direct` (no proxy protocol), `ss-aes128`
(Shadowsocks AES-128-GCM), `trojan-tls`, `vmess-grpc-tls` and `hysteria2`. Every figure is Concord relative to that
section's reference core (mihomo unless noted), as a percentage.

## How It Is Measured

The bench tool in `tools/bench` runs four processes on one machine over loopback: a load client, the core under test
(Concord or mihomo, taking the load on its SOCKS5 port), a mihomo server for the case's protocol, and an origin that
sends, receives and echoes.

| Workload | What it does |
|---|---|
| Download, upload | One TCP flow at full speed, origin to client or client to origin |
| Request/response | One connection exchanging 64-byte requests and replies, one at a time |
| New connections | 1,500 connections, 16 at a time, each opened, used for one byte and closed |
| UDP | UDP echo through SOCKS5 UDP ASSOCIATE, 1,200-byte datagrams with 64 in flight |

- On Linux the client, the core, the server and the origin are pinned to separate CPUs (2 for the core, 2 for the
  server, 1 for the origin, 3 for the client), and both cores run as many worker threads as they have CPUs.
- Each of six rounds starts fresh processes for both cores, and the order alternates between rounds. Throughput and
  latency windows last 3 s after 0.7 s of warm-up.
- CPU per GB, per transaction and per connection is the core's own CPU time, each core at its own top speed. Server
  CPU is the mihomo server's, the same binary in both arms, so it shows what the client's framing costs the server.
- No workload here is rate-capped. Under a cap a VM charges each process several times more CPU per byte for the
  vCPUs that sleep between bursts, which can make either arm look the more expensive one, so capped readings are taken
  with and without a loop that keeps the CPUs awake, and none appear on this page.
- Linux: the figure is the ratio of the medians over rounds, with a 95% bootstrap interval. It counts as a lead or a
  deficit only when the interval excludes no change and a Mann-Whitney test gives p < 0.05; otherwise it is a tie.
- macOS, SOCKS5 port: there is no CPU pinning, so all four processes share the VM's CPUs and whole rounds move
  together. The ratio is taken within each round and averaged, with a 95% bootstrap interval. It counts only when the
  interval excludes no change and the difference is larger than the resolution: the smallest difference a run of Concord
  against itself could tell from noise. Rounds disturbed by other work on the host are dropped (one `hysteria2` round).

## Setup

- Concord: a pre-release build of 0.1.0. The Linux and macOS builds differ on the measured paths only in zeroing
  cipher keys when they are freed. Changes to the data path made after these runs are not measured on this page. Later
  sections note where a newer pre-release build of 0.1.0 was measured, and where a cell was measured again on a later
  build against the same reference.
- mihomo: `v1.19.33`, built from upstream with `CGO_ENABLED=0 go build -tags with_gvisor -trimpath -ldflags '-s -w'`.
- `sing-box` (Linux TUN): `v1.15.0-alpha.13`, built from upstream with `CGO_ENABLED=0 go build -trimpath -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=1.15.0-alpha.13' -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -buildid=" -tags "with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_ccm,with_ocm,with_cloudflared,with_naive_outbound,with_usbip,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0,with_purego" ./cmd/sing-box`.
- `sing-box` (macOS and Windows TUN): `v1.15.0-alpha.17`, built the same way with that version number, with Go 1.27.4.
- Linux: an Ubuntu 26.04 arm64 VM with 8 vCPUs, 7.2 GiB and kernel 7.0, on an Apple M4 Pro.
- macOS, SOCKS5 port: a macOS 27.2 arm64 VM with 4 vCPUs and 6 GiB, on the same machine. The TUN section gives its own
  VM.

Absolute numbers depend on the machine and are not given; compare ratios only within one platform.

## Linux

Higher is better for rates, lower for CPU, latency and memory. "tie" means no significant difference.

| Metric | `direct` | `ss-aes128` | `trojan-tls` | `vmess-grpc-tls` | `hysteria2` |
|---|---|---|---|---|---|
| Download, Gbit/s | tie (+1.5%) | +30.7% | +44.0% | +5.1% | tie (+7.2%) |
| Download, CPU per GB | -5.1% | -20.2% | -31.4% | -21.2% | -38.5% |
| Download, server CPU per GB | | -6.1% | tie (-4.9%) | -3.1% | -10.0% |
| Upload, Gbit/s | tie (+2.7%) | +2.2% | tie (+2.2%) | +16.9% | tie (-0.3%) |
| Upload, CPU per GB | -5.4% | tie (+3.1%) | tie (-2.9%) | -23.7% | tie (-2.5%) |
| Upload, server CPU per GB | | -2.8% | tie (-2.1%) | -13.2% | tie (-4.4%) |
| Request/response, transactions/s | +4.3% | +2.0% | tie (+1.2%) | +3.6% | +8.6% |
| Request/response, CPU per transaction | -24.3% | -29.0% | -27.6% | -43.9% | -47.8% |
| Request/response, p99 latency | -27.1% | tie (-1.8%) | tie (+1.2%) | tie (+0.1%) | -9.0% |
| New connections/s | +36.7% | +23.7% | +41.3% | +13.3% | tie (+2.5%) |
| CPU per connection | -19.9% | -15.0% | -37.0% | -19.0% | tie (+0.5%) |
| Connection p99 latency | -56.6% | -34.4% | -31.6% | -21.8% | tie (-13.9%) |
| UDP, Mbit/s | +29.2% | +58.9% | +60.5% | | +35.4% |
| UDP, CPU per GB | -25.6% | -41.1% | -33.5% | | -52.0% |
| UDP, server CPU per GB | | -9.4% | -8.9% | | -11.2% |
| UDP, round-trip p99 | -38.8% | -25.4% | -41.5% | | -20.3% |
| Peak memory during download | -40.3% | -49.4% | -48.5% | -52.5% | -52.3% |

`direct` has no proxy server, and `vmess-grpc-tls` has no UDP workload in this set.

### OpenVPN

The `openvpn` (UDP) and `openvpn-tcp` cases are measured on their own terms, so their figures are not comparable with
the table above. The server is a real OpenVPN 2.6.19 rather than mihomo, with tls-crypt, certificate authentication,
AES-256-GCM and data channel offload disabled. It runs in the far namespace of an unshaped veth link
(`--link ts=usec`) with the same CPU pinning as above, and its tunnel ends there, so the load reaches the origin
through the tunnel. Each workload runs eight rounds of 20 s, with fresh processes and alternating order. The OpenVPN
server is single-threaded. Where both arms keep it at one full CPU, marked "server-bound", throughput shows the
server's limit; where Concord still leads there, the server spends less CPU per byte on Concord's traffic.

| Metric | `openvpn` | `openvpn-tcp` |
|---|---|---|
| Download, Gbit/s | +111% | +45.7% (server-bound) |
| Download, CPU per GB | -67% | -49.0% |
| Upload, Gbit/s | +72% | tie (+21.4%, server-bound) |
| Upload, CPU per GB | -83% | -23.8% |
| Several flows, Gbit/s | +100% | +29.6% (server-bound) |
| Request/response, transactions/s | +15.4% | +14.7% |
| Request/response, CPU per transaction | -58.6% | -54.2% |
| Request/response, p99 latency | -35.3% | -23.0% |
| New connections/s | +79.3% | +60.1% |
| CPU per connection | -42.9% | -25.2% |
| Connection p99 latency | -49.7% | tie (-45.2%) |
| UDP, Mbit/s | +64.3% | +36.9% |
| UDP, CPU per GB | -53.0% | -33.4% |
| UDP, round-trip p99 | -53.7% | -45.0% |
| Peak memory during download | -55% | -51.8% |

### WireGuard

The `wireguard` case is measured on the same 8-vCPU Linux arm64 VM with a later pre-release build of 0.1.0 against
mihomo `v1.19.33`, over a veth link to a Linux kernel `wg0` peer at MTU 1408. Each workload runs five fresh rounds of
5 s after 1 s of warm-up with alternating order, judged as above (ratio of medians with a 95% bootstrap interval and
Mann-Whitney p < 0.05). There are no drops at the peer; at the 212 KiB limit both cores' receive sockets drop a few
hundred datagrams per round, and none at 7 MiB. The table shows both the Linux default socket buffer limit (212 KiB)
and a 7 MiB limit.

| Workload and metric | 212 KiB socket buffer | 7 MiB socket buffer |
|---|---|---|
| Single-flow echo, Gbit/s | +27.5% [+13.1%, +39.7%] | +54.3% [+40.5%, +60.5%] |
| Single-flow echo, core CPU per GB | -36.6% [-38.1%, -34.2%] | -32.9% [-35.5%, -29.6%] |
| Four-flow echo, Gbit/s | | +54.0% [+29.3%, +74.6%] |
| Four-flow echo, core CPU per GB | | -33.6% [-40.4%, -26.4%] |
| Four-flow echo, Jain fairness | | 0.999 against 0.650 (+53.5%) |
| Four-flow echo, slowest flow | | +285.4% [+94.6%, +457.7%] |
| 64-byte request/response, transactions/s | +8.9% [+6.5%, +10.0%] | +7.6% [+5.4%, +25.3%] |
| 64-byte request/response, core CPU per transaction | -48.2% [-49.4%, -45.9%] | -47.7% [-50.5%, -43.6%] |
| 64-byte request/response, p50 latency | -7.8% [-8.9%, -6.3%] | -6.9% [-22.2%, -4.7%] |
| 64-byte request/response, p99 latency | -7.6% [-10.6%, -1.3%] | -10.5% [-19.9%, -2.6%] |

### TUN

Linux TUN is measured on the same VM with a later pre-release build of 0.1.0 against `sing-box` `v1.15.0-alpha.13` on
its default Go TUN stack (`sing-tun`), using native multi-queue TUN with offload at MTU 1500 over an unshaped veth link
(`--tun --tun-mtu 1500 --link ts=usec`), with 2 CPUs for the core, 3 for the server, 1 for the origin and 2 for the
client. Each `direct` workload runs six fresh rounds of 3 s after 1 s of warm-up with alternating order, judged as
above. Positive figures on CPU or latency rows mean Concord is slower or uses more CPU than `sing-box`.

| Metric | `direct` over TUN |
|---|---|
| Download, Gbit/s | +52.2% [+35.1%, +68.4%] |
| Download, core CPU per GB | -35.7% [-41.9%, -27.5%] |
| Upload, Gbit/s | +24.3% [+9.5%, +40.2%] |
| Upload, core CPU per GB | -20.0% [-29.1%, -9.2%] |
| Eight flows, Gbit/s | +166.7% [+136.9%, +212.5%] |
| Eight flows, core CPU per GB | -26.3% [-37.0%, -17.0%] |
| Eight flows, Jain fairness | 1.000 in both |
| Request/response, transactions/s | tie (-0.4%) |
| Request/response, core CPU per transaction | +7.0% [+0.8%, +15.4%] (trails) |
| Request/response, p50 latency | tie (+1.6%) |
| Request/response, p99 latency | tie (-17.2%) |
| UDP, Mbit/s | tie (+3.4%) |
| UDP, core CPU per GB | tie (-3.3%) |
| UDP, round-trip p99 | tie (+4.8%) |
| UDP request/response, rate | tie (-6.1%) |
| UDP request/response, core CPU per GB | +19.4% [+10.9%, +28.2%] (trails) |
| UDP request/response, round-trip p50 | +6.7% [+3.0%, +11.6%] (trails) |
| UDP request/response, round-trip p99 | tie (+5.6%) |
| Peak memory across workloads | -63.6% to -67.0% |

## macOS

The last column is the resolution for `direct` and for the proxied cases (measured on `ss-aes128`). "not judged"
marks a metric whose run of Concord against itself varied too much between rounds to decide anything (12% for
`direct` new connections, 31% for download server CPU). The server spent more CPU per GB on Concord's `ss-aes128` and
`trojan-tls` downloads, but within that variation, and a later run of the same builds on 8 vCPUs did not repeat it
(-15% and +4%). Peak memory is the ratio of the medians.

| Metric | `direct` | `ss-aes128` | `trojan-tls` | `vmess-grpc-tls` | `hysteria2` | Resolution |
|---|---|---|---|---|---|---|
| Download, Gbit/s | tie (+0.3%) | +20.7% | tie (+1.1%) | tie (+7.0%) | +21.2% | 4.8% / 17.2% |
| Download, CPU per GB | tie (-3.0%) | -34.4% | -17.0% | -36.1% | -46.6% | 3.9% / 5.0% |
| Download, server CPU per GB | | +58.1% not judged | +25.4% not judged | -7.5% not judged | -1.8% not judged | 61.9% |
| Upload, Gbit/s | tie (-0.5%) | tie (+0.8%) | tie (+3.9%) | +17.6% | +45.7% | 6.4% / 17.1% |
| Upload, CPU per GB | tie (-2.5%) | -18.6% | -32.5% | -31.3% | -45.5% | 5.9% / 16.4% |
| Upload, server CPU per GB | | tie (+1.9%) | tie (+6.6%) | tie (-9.1%) | -16.4% | 15.2% |
| Request/response, transactions/s | +9.1% | tie (-2.4%) | tie (-3.9%) | tie (+1.2%) | +9.8% | 5.5% / 7.8% |
| Request/response, CPU per transaction | -41.2% | -39.4% | -37.8% | -50.2% | -56.7% | 5.1% / 6.8% |
| Request/response, p99 latency | tie (-5.7%) | tie (-5.1%) | tie (+5.8%) | tie (+13.7%) | tie (-10.4%) | 34.4% / 16.6% |
| New connections/s | -7.8% not judged | tie (+9.2%) | +30.8% | +15.0% | tie (+0.3%) | 23.9% / 9.9% |
| CPU per connection | -7.1% not judged | -33.5% | -48.2% | -38.2% | -20.4% | 8.3% / 17.7% |
| Connection p99 latency | -30.9% not judged | tie (+5.0%) | tie (-31.2%) | tie (+22.1%) | tie (-10.3%) | 330.1% / 69.6% |
| UDP, Mbit/s | +20.9% | tie (+13.7%) | +27.1% | | +39.1% | 12.7% / 14.0% |
| UDP, CPU per GB | -28.6% | -37.0% | -47.9% | | -50.1% | 16.3% / 11.9% |
| UDP, server CPU per GB | | tie (+2.3%) | tie (-7.8%) | | -14.0% | 12.8% |
| UDP, round-trip p99 | -19.4% | -25.4% | -21.5% | | -32.8% | 19.4% / 15.7% |
| Peak memory during download | -72.8% | -70.4% | -69.6% | -55.8% | -66.4% | |

### TUN

macOS TUN is measured against `sing-box` `v1.15.0-alpha.17` (`sing-tun` `95b95fdbf4fc`) on its default Go TUN stack at
MTU 1500, with pre-release builds of Concord 0.1.0 from December 10–11, 2026. The core and the load run in a macOS 27.2
arm64 VM with 8 vCPUs and 8 GiB; the origin and the proxy server (mihomo `v1.19.33`) run on the host, an Apple M4 Pro,
across the VM's network. `direct` has no proxy server; the other two columns reach it with Shadowsocks 2022
(`2022-blake3-aes-128-gcm`) or SOCKS5. Download and upload are one TCP flow at full speed, request/response is 64 bytes
each way on one connection, and UDP is an echo of 1,200-byte datagrams with 64 in flight.

Each trial starts a fresh core and measures 5 s after 2 s of warm-up, and the two cores alternate which goes first.
There are six rounds for `direct` (five, of 10 s each, for its request/response), three through the proxy server and
eight for UDP through it. Each figure is the median over rounds of the ratio within the round, with a 95% bootstrap
interval; over three rounds that interval is the range of the three. It counts as a lead or a deficit only when the
interval excludes no change and the difference is over 5% for `direct`, or over 10% through the proxy server;
otherwise it is a tie. CPU is the core process's own. Positive figures on CPU or latency rows mean Concord is slower or
uses more CPU than `sing-box`.

SOCKS5 UDP CPU was measured again with a pre-release build of 0.1.0 from December 12, 2026, after Concord began
receiving relayed datagrams in batches (`recvmsg_x`), against the same `sing-box` build, proxy server and VM, over eight
rounds: -6.3% [-10.2%, -4.8%], a tie under the 10% margin. The first run gave +10.2% [+8.9%, +11.2%] (trails). Against
the build just before it, the change used 15.1% [13.8%, 16.0%] less CPU per GB on that cell and moved the median UDP CPU
on `direct` and Shadowsocks 2022 by less than 5%.

| Metric | `direct` | Shadowsocks 2022 | SOCKS5 |
|---|---|---|---|
| Download, Gbit/s | tie (-2.8%) | tie (-4.9%) | tie (+1.8%) |
| Download, core CPU per GB | tie (+3.6%) | tie (+4.0%) | tie (-6.5%) |
| Upload, Gbit/s | tie (+1.7%) | tie (+0.8%) | tie (+2.3%) |
| Upload, core CPU per GB | -8.2% [-8.9%, -6.6%] | -15.3% [-17.5%, -14.7%] | tie (-8.3%) |
| Request/response, transactions/s | tie (-0.8%) | +30.3% [+28.6%, +30.7%] | tie (+2.0%) |
| Request/response, core CPU per transaction | tie (-1.3%) | -36.7% [-36.7%, -36.4%] | tie (+4.9%) |
| Request/response, p50 latency | tie (+0.2%) | -23.5% [-23.6%, -23.2%] | tie (-0.4%) |
| Request/response, p99 latency | tie (-0.4%) | -17.6% [-17.7%, -17.3%] | tie (+1.0%) |
| UDP, Mbit/s | tie (-2.7%) | tie (+1.5%) | tie (+0.1%) |
| UDP, core CPU per GB | tie (-1.5%) | -42.0% [-42.4%, -41.2%] | tie (-6.3%) |
| UDP, round-trip p99 | tie (+3.1%) | tie (+2.0%) | tie (+3.1%) |
| Peak memory across workloads | -47.0% to -62.6% | -46.9% to -65.0% | -45.4% to -62.9% |

## Windows

Windows is measured in a Windows 11 ARM64 virtual machine (build 10.0.26300, 6 vCPUs, 8 GiB) on an Apple M4 Pro, not
on a native Windows machine.

### TUN

TUN is measured against `sing-box` `v1.15.0-alpha.17` (`sing-tun` `95b95fdbf4fc`) on its default Go TUN stack at MTU
1500 over `wintun`, with pre-release builds of Concord 0.1.0 from December 11, 2026. The core and the load run in the
VM; the origin and the proxy server (mihomo `v1.19.33`) run on the host, across the VM's network. The columns and
workloads are those of macOS TUN above.

In the first run each cell has five rounds. Each trial starts a fresh core and measures 5 s after 2 s of warm-up, and
the two cores alternate which goes first. Each figure is the median over rounds of the ratio within the round, with a
95% bootstrap interval. It counts as a lead or a deficit only when the interval excludes no change and the difference is
over 5% for `direct`, or over 10% through the proxy server; otherwise it is a tie. CPU is the core process's own, which
leaves out what the `wintun` driver spends in system threads. Positive figures on CPU or latency rows mean Concord is
slower or uses more CPU than `sing-box`. Results swing widely from round to round in this VM, so some large differences
between the medians are still ties. UDP Mbit/s and CPU on `direct` and SOCKS5 were measured again with a pre-release
build of 0.1.0 from December 12, 2026, against the same `sing-box` build, VM and host-side servers, over 28 rounds each.
The first run, over five rounds, gave `direct` -8.1% [-14.6%, -4.2%] Mbit/s and +20.7% [+6.4%, +28.0%] CPU per GB, and
SOCKS5 a tie (+0.1%) and +16.6% [+13.8%, +27.7%].

| Metric | `direct` | Shadowsocks 2022 | SOCKS5 |
|---|---|---|---|
| Download, Gbit/s | tie (+8.5%) | tie (+6.6%) | tie (-1.9%) |
| Download, core CPU per GB | tie (-2.6%) | tie (+4.3%) | tie (-24.0%) |
| Upload, Gbit/s | tie (-5.5%) | tie (-3.2%) | tie (-5.1%) |
| Upload, core CPU per GB | -33.1% [-40.1%, -22.0%] | tie (-11.3%) | -36.1% [-53.4%, -12.4%] |
| Request/response, transactions/s | tie (+23.9%) | tie (+5.8%) | tie (+48.2%) |
| Request/response, core CPU per transaction | tie (-0.7%) | -18.3% [-44.2%, -14.6%] | tie (-5.9%) |
| Request/response, p50 latency | tie (-24.3%) | tie (-0.3%) | tie (-34.7%) |
| Request/response, p99 latency | tie (-17.6%) | tie (-7.3%) | tie (-17.0%) |
| UDP, Mbit/s | tie (-4.6%) | tie (-2.0%) | tie (+1.0%) |
| UDP, core CPU per GB | +18.8% [+4.1%, +30.3%] (trails) | -39.4% [-46.0%, -29.7%] | +19.6% [+11.5%, +25.8%] (trails) |
| UDP, round-trip p99 | tie (-0.2%) | tie (-3.3%) | tie (-5.7%) |
| Peak memory across workloads | -68.9% to -75.9% | -64.0% to -75.1% | -69.0% to -74.9% |

## Android

Concord inside an Android host app, against the same app on its Go core (a mihomo fork), on a phone with a Qualcomm
Snapdragon 888 (Android 14), with a later pre-release build of Concord. Each app carries the load through its own VPN
(`VpnService`) with no proxy (`direct`) and its default TUN settings. The bench attaches to the running app
(`concord-bench run --attach … --via tun`) and sends as another app's uid; the origin is another machine reached over
a Wi-Fi hotspot of about 230 Mbit/s.

So every rate is bound by the link: the comparison is CPU per byte, latency and memory; the throughput ceiling is
measured in the emulator below. Each app ran eight rounds of 5 s, in four sessions that alternate the order, on charge with the
screen off and no thermal throttling. CPU is the app process's own CPU time. Figures are the ratio of the medians with
a 95% bootstrap interval, judged as on Linux. "Four flows" is four parallel downloads.

| Metric | Concord against the Go core |
|---|---|
| Download, CPU per GB | -37.1% |
| Upload, CPU per GB | -59.2% |
| Four flows, CPU per GB | -39.7% (fairness 1.000 in both) |
| UDP, CPU per GB | -48.6% |
| UDP, round-trip p99 | -11.6% |
| Request/response, CPU per transaction | -37.4% |
| Request/response, p50 latency | -3.7% |
| Request/response, p99 latency | tie (-6.0%) |
| UDP request/response, round-trip p50 | -3.9% |
| UDP request/response, round-trip p99 | tie (-6.8%) |
| Rates | link-bound: TCP ties, UDP +3.8%, transactions/s +3.6% |
| Memory 30 s after a cold start (PSS) | 30.0 against 66.4 MiB (-55%) |

For the cold start both apps were force-stopped and started by their start action with no UI, so neither had the
Flutter engine loaded; PSS is read from `smaps_rollup`, in two passes of opposite order.

**Proxied traffic on the phone.** On the same phone over a Wi-Fi hotspot (about 120 Mbit/s, so rates remain
link-bound), a later pre-release build of 0.1.0 inside the host app was compared against the same app on its Go
(mihomo) core and against SFA (`sing-box` `v1.15.0-alpha.13`) on `hysteria2`, `tuic` (mihomo `v1.19.33` server) and
`wireguard` (`sing-box` `v1.15.0-alpha.13` peer at MTU 1408). Each app ran eight rounds of 5 s in four rotating
sessions, screen off, on charge and with no thermal throttling, judged as on Linux.

| Metric (Concord against the Go-core app) | `hysteria2` | `tuic` | `wireguard` |
|---|---|---|---|
| Download, CPU per GB | tie (-18.7% [-32%, +0%]) | -24.1% [-33%, -3%] | -30.2% [-35%, -23%] |
| Upload, CPU per GB | -47.2% [-62%, -40%] | -47.3% [-54%, -42%] | -40.4% [-58%, -33%] |
| Four flows, CPU per GB | -21.5% [-38%, -9%] | -28.5% [-33%, -11%] | -25.5% [-30%, -13%] |
| UDP, CPU per GB | -35.7% [-39%, -33%] | -38.2% [-46%, -35%] | -26.0% [-29%, -18%] |
| Request/response, CPU per transaction | -23.9% [-28%, -23%] | -24.2% [-30%, -21%] | -26.9% [-29%, -25%] |
| Request/response, p50 / p99 latency | tie (-1.4%) / tie (+6.1%) | tie (-0.7%) / tie (+4.3%) | tie (-5.3%) / tie (-3.3%) |
| Peak memory across workloads | -49.0% to -56.2% | -49.2% to -55.9% | -48.7% to -55.0% |
| Rates | link-bound: all TCP and UDP rates tie; 0% UDP loss in Concord | | |

On `hysteria2` download, CPU cycles per byte are -39.9% [-42%, -35%] even though CPU time per GB crosses zero. In the
same sessions against SFA (`sing-box` `v1.15.0-alpha.13`), Concord used less CPU per GB on every workload across all
three protocols: `hysteria2` -61.4% download, -68.8% upload, -60.3% four flows, -44.2% UDP and -46.4% request/response
CPU per transaction; `tuic` -25.0% download, -45.8% upload, -26.8% four flows, -29.7% UDP and -46.8% per transaction;
`wireguard` -45.0% download, -11.2% upload, -36.5% four flows, -20.8% UDP and -40.1% per transaction. Peak memory
against SFA was -45.1% to -54.7% across the three protocols.

**A link that loads the core.** The Android emulator (arm64, API 34, 4 vCPUs, 4 GiB, on an Apple M4 Pro) runs the origin
and a SOCKS5 relay (the sing-box command-line client) inside itself, so no traffic leaves it and the apps, not a link,
set the rate. The host app on Concord is compared with SFA, the sing-box app, on its default TUN stack (sing-tun's Go
stack). Each app sends the bench's load to the relay through its own VPN at the same MTU, one flow per workload and four
for "four flows". In the first session each app ran five rounds of 10 s, each in a fresh process with the order
rotating, in one emulator session per MTU. CPU is the app process's own CPU time; figures are judged as on Linux.

| Metric | MTU 1500 | MTU 9000 |
|---|---|---|
| Download, Gbit/s | +18.6% | tie (+1.8%) |
| Download, CPU per GB | -18.6% | -3.7% [-12%, -2%] |
| Upload, Gbit/s | +17.8% | tie (-3.7%) |
| Upload, CPU per GB | -13.2% | -23.2% [-28%, -19%] |
| Four flows, Gbit/s | +30.5% | tie (+0.7%) |
| Four flows, CPU per GB | -25.4% | tie (-2.4%) |
| Peak memory | -40% to -45% | -43% to -46% |

At MTU 9000, download and upload were measured again on December 11, 2026, with a pre-release build of 0.1.0 from that
day against SFA `v1.15.0-alpha.13`, on the same emulator, relay and MTU: eight rounds that rotate Concord, a second copy
of the same Concord app and SFA, each in a fresh process. The two Concord copies differed by +1.3% [-5%, +7%] in upload
rate, the setup's own noise; the CPU leads have Mann-Whitney p = 0.005 (download) and p < 0.001 (upload). The first
session gave -2.8% and -12.7% for the rates and +2.2% and -15.8% for CPU per GB. Fairness among the four flows is 1.000
in both apps. In this setup the TUN queue drops about one packet per MB of upload, so upload exercises out-of-order
reassembly; before reassembly stopped copying a whole out-of-order range for each segment, Concord's upload at MTU 1500
was 17% below SFA's at 29% more CPU per GB.

## Tailscale Node Connections

When a Tailscale node has a dialer-proxy, Concord carries the connections the node makes (control, DERP and
WireGuard's UDP). A carried connection that has to wait for Concord parks a goroutine rather than holding a thread.
Unlike the rest of this page, these figures compare Concord with its build from just before that change. Each figure
is the mean over rounds, which alternate the builds, of the change within the round, with a 95% t interval; it counts
only when the interval excludes no change, and is a tie otherwise. The download, upload and request/response run
through a node whose dialer-proxy goes direct. Linux is the VM above. Windows is a Windows 11 ARM64 VM on the same
machine, over 14 rounds.

| Metric | Linux | Windows |
|---|---|---|
| Download, throughput | +2.8% | tie (+1.0%) |
| Download, CPU per MiB | -4.3% | tie (-0.2%) |
| Upload, throughput | +37.3% | tie (-1.3%) |
| Upload, CPU per MiB | -21.2% | +5.2% |
| Request/response, transactions/s | +6.3% | tie (+8.0%) |
| Request/response, p50 latency | -6.1% | -3.5% |
| Request/response, CPU per transaction | -8.7% | -8.2% |

Windows upload costs more CPU per MiB than before. When a carried connection can go on, Concord calls into the
Tailscale library from one of its own threads, and on Windows Go attaches a runtime thread on every such call and
detaches it afterwards (about 4.5 µs a call on this VM). An upload makes about 106 of these calls per MiB, about
0.5 ms of the 0.6 ms per MiB it gained. Before, the same upload woke a blocked thread 430 to 475 times per MiB. Every
call finds a goroutine waiting, so calling only when one waits would save none of them.

## Not Covered Yet

- Windows, apart from TUN and the Tailscale node connections above.
- TUN: on Linux anything but `direct`; on macOS and Windows several flows at once, new connections, UDP
  request/response, the proxy server's CPU, and proxy protocols other than Shadowsocks 2022 and SOCKS5.
- The other protocols and workloads (several flows at once on the SOCKS5 set, idle connections, large profiles), and
  links with added delay or loss.
- On Android: proxy protocols other than `hysteria2`, `tuic` and `wireguard`, new connections, and a link that loads
  the core on a phone rather than in the emulator.
- MITM, which mihomo does not have: the bench's MITM cases compare Concord's own tiers (off, passed through,
  decrypted, with rules, scripts or modules) with one another, and no Go reference runs them.

## Reproducing

Build mihomo as above, then from the repository root:

```sh
cargo xtask bench --quick --no-baseline --mihomo /path/to/mihomo \
  --rounds 6 --fresh-cores --cpus core=0-1,server=2-3,origin=4,client=5-7
```

Leave out `--cpus` on macOS. For Linux TUN against `sing-box`, run as root:

```sh
cargo xtask bench --full --no-baseline --cases direct \
  --core singbox=singbox:/path/to/sing-box \
  --workloads udp-stream,udp-rr,tcp-rr,tcp-down,tcp-up,tcp-multi \
  --rounds 6 --duration 3 --warmup 1 --fresh-cores \
  --tun --tun-mtu 1500 --link ts=usec \
  --cpus core=0-1,server=2-4,origin=5,client=6-7
```

If `--mihomo` (or `MIHOMO` / `CONCORD_BENCH_MIHOMO`) is also set on a `--tun` run, add `--tun-mihomo` so the mihomo
arm runs as a diagnostic arm while `sing-box` remains the reference. `xtask bench` builds Concord and the bench tool in
release and writes the run to `target/bench/runs/<time>/`: `report.md` gives each metric's median and Concord's ratio
to the reference with its interval, and `results.json` holds every trial. Run nothing else on the machine while it
measures.

For macOS or Windows TUN, build `concord` and `concord-bench` in release
(`cargo build --release --locked -p concord-desktop -p bench`) and build `sing-box` `v1.15.0-alpha.17` with Go 1.27.4
and the flags above. Start the core under test with its TUN on, as root or as administrator, with this profile for
Concord:

```yaml
tun: {enable: true, stack: system, auto-route: true, auto-detect-interface: true, mtu: 1500}
dns: {enable: false}
ipv6: false
log-level: error
find-process-mode: off
rules: ["MATCH,DIRECT"]
```

or this configuration for `sing-box`:

```json
{
  "log": {"level": "error"},
  "inbounds": [{"type": "tun", "mtu": 1500, "address": ["172.19.0.1/30"], "auto_route": true}],
  "outbounds": [{"type": "direct", "tag": "out"}],
  "route": {"auto_detect_interface": true, "final": "out"}
}
```

For the other two columns, make the proxy server the only outbound in each: a node under `proxies` named by the `MATCH`
rule for Concord, a `shadowsocks` or `socks` outbound for `sing-box`. Then measure one workload of the running core
against an origin on another machine:

```sh
# On the other machine:
concord-bench origin --bind <its address> --base-port 47000
# Beside the core, as root or as administrator:
concord-bench run --attach concord=pid:<core's pid> --via tun --origin <that address>:47000 \
  --workloads tcp-down --rounds 1 --duration 5 --warmup 2 --out <dir>
```

The workloads are `tcp-down`, `tcp-up`, `tcp-rr` and `udp-stream`; `direct` `tcp-rr` on macOS ran with `--duration 10`.
A trial is one such run against a freshly started core, and a round is one trial of each core; `results.json` in
`<dir>` holds the trial's figures. For each figure, divide Concord's value by `sing-box`'s within each round and take
the median of those ratios; its 95% interval runs from the 2.5th to the 97.5th percentile of the medians of 10,000
resamples of the rounds, drawn with replacement. Peak memory (`peak_mib`) is instead the ratio of the two cores'
medians.
