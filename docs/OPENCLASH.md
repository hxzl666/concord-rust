# Concord × OpenClash Replacement Contract and Differences Checklist

> **Current Status: Conditionally replaceable (full real-device matrix verification has not yet been completed; not claimed as "seamlessly complete").**
> Concord has aligned with OpenClash on static musl builds, CLI/signal contracts, REST API contracts, fail-closed security boundaries, and upgrade/rollback scripts; however, the OpenWrt real-device data plane (GL-MT3000 transparent proxy/TUN/DNS/512MB RAM), live dashboard integration testing, and Tailscale (`tsnet`) remain **Unverified** items and must pass acceptance testing on a non-production physical device before cutting over to production.

Status legend:
- **Aligned**: Code and targeted automated tests are aligned with the OpenClash / mihomo contract.
- **Intentional Difference**: Security or architectural differences deliberately retained by Concord (not intended to be weakened).
- **Unverified**: Still lacking real-device hardware, live dashboard, or external environment verification.

---

## 1. Paths, Naming, and Process Identification

| Contract Item | OpenClash / mihomo Convention | Concord Current Status | Status |
|---|---|---|---|
| Core binary path | `/etc/openclash/core/clash_meta` | Static musl asset is released as `clash_meta-<arch>-musl`; `scripts/openclash-install.sh` installs it to `/etc/openclash/core/clash_meta` | Aligned |
| Compatibility symlink | `/etc/openclash/clash -> /etc/openclash/core/clash_meta` | Install script atomically creates and verifies the `/etc/openclash/clash` symlink | Aligned |
| `pidof clash` and procd process identification | OpenClash relies on `pidof clash` and `ubus call service list` to determine liveness | When invoked via the `/etc/openclash/clash` symlink, `argv[0]` is `clash`, but real-device OpenWrt BusyBox `pidof`/procd testing has not yet been performed | Unverified |
| Working directory and relative paths | `-d /etc/openclash`; external GeoIP/GeoSite/MMDB, rule-sets, and proxy-providers in config may use relative paths | Supports `-d` to specify the home directory and resolve relative paths; GeoIP reads the MMDB, or a local `GeoIP.dat` in the home directory when no MMDB is loaded (the `geox-url.geoip` download URL is not fetched) | Aligned |
| `SAFE_PATHS` read-only files outside home directory | mihomo allows accessing directories outside home via `SAFE_PATHS` and follows symlinks | When not running with elevated privileges, `external-ui`, file-based proxy/rule providers, certificates, profile file reads, and `PUT /configs` `path` support `SAFE_PATHS`; **write operations are rejected, `..` traversal is forbidden, and any symlinks are rejected** | Intentional Difference |
| `root`/`nogroup` procd runtime environment | OpenClash init script starts as `root`/`nogroup` | Needs live verification of permissions and `HomeDir` checks under the target OpenWrt firmware and procd environment | Unverified |

---

## 2. `-v` Version Output

| Contract Item | OpenClash / mihomo Convention | Concord Current Status | Status |
|---|---|---|---|
| `-v` / `--version` output format | `Mihomo Meta <version> <os> <arch> ...`; OpenClash `coremetacv()` extracts the 3rd field and checks for `Meta` | Outputs `Mihomo Meta v1.19.0-concord-0.2.2 <os> <arch> (concord v0.2.2)`, with the 3rd field being `v1.19.0-concord-0.2.2` | Aligned |
| Version override environment variable | — | Supports `CONCORD_FAKE_VERSION` to override the 3rd field (unset by default) | Aligned |
| OpenClash LuCI periodic `-v` invocation | Overview/status pages invoke `clash_meta -v` | `-v` only prints the string and exits immediately without loading config or initializing the runtime; real OpenWrt LuCI page recognition has not yet been verified on device | Unverified |

---

## 3. Startup Arguments and Environment Variables

| Contract Item | OpenClash / mihomo Convention | Concord Current Status | Status |
|---|---|---|---|
| Core flags `-d` / `-f` / `-c` / `--config` | Go `flag` style (`-flag val` / `-flag=val` / `--flag`), order-independent | Fully supports `-d`/`--directory`, `-f`/`-c`/`--config`, defaulting to `<dir>/config.yaml` | Aligned |
| Config validation `-t` | `-t -d /etc/openclash -f <file>`, exits 0 on success and 1 on failure | Supports `-t` and `-t -d <dir>` (validates `<dir>/config.yaml` by default), returning a non-zero exit code on failure; compatible with `--json` and `--android` | Aligned |
| Inline config and override flags | `-config <base64>`, `-ext-ctl`, `-ext-ui`, `-secret`, `-age-secret-key`, and corresponding `CLASH_*` environment variables | Supported, with CLI flags taking precedence over environment variables and YAML; overrides are preserved across reload/SIGHUP | Aligned |
| `-m` (`geodata-mode`) | Switches between dat/mmdb loading modes | Accepts `-m` and logs a warning; Concord always uses native MMDB + GeoSite.dat | Intentional Difference |
| `-ext-ctl-unix` / `-ext-ctl-tls` / `-ext-ctl-pipe` | Enables Unix Socket / TLS / Named Pipe controller | Only supports plain TCP `-ext-ctl`; logs a warning under `-t`, and explicitly fails fast with exit code 1 in run mode | Intentional Difference |
| Memory watchdog extension flags | mihomo has no such flags | Concord extensions: `--memory-watchdog`, `--memory-limit`, `--memory-safety-margin`, `--memory-report-only` (disabled by default) | Intentional Difference |

---

## 4. Signals and Lifecycle

| Contract Item | OpenClash / mihomo Convention | Concord Current Status | Status |
|---|---|---|---|
| `SIGHUP` hot reload | Re-reads startup config; retains previous running config on failure | Supports `SIGHUP` to re-read the source config (without overwriting `<home>/config.yaml`); retains the current running config if parsing or building fails | Aligned |
| `SIGTERM` / `SIGINT` graceful shutdown | procd sends `SIGTERM` on stop, releasing ports and TUN | Catches termination signals, stops the controller first, then gracefully shuts down the engine, listening ports, DNS, and TUN device | Aligned |
| Fail-closed on config failure | mihomo may fall back to direct or pass-through in certain error scenarios | Returns a non-zero exit code on startup/config load failure; built-in empty config refuses all application traffic (`refuse_all`), allowing only the core's own bootstrap connections | Intentional Difference |
| Loading real OpenClash config after Ruby YAML overrides | OpenClash rewrites config via Ruby scripts before startup | Has not yet loaded a full live-generated OpenClash config on a physical device or stress-tested procd respawn | Unverified |

---

## 5. REST / WebSocket API

| Contract Item | OpenClash / mihomo Convention | Concord Current Status | Status |
|---|---|---|---|
| `GET /` and `GET /version` | Returns greeting and `{"meta": true, "version": "..."}` | `GET /` returns `{"hello":"clash.meta"}`; `GET /version` returns `{"meta":true,"version":"v0.2.2"}` | Aligned |
| `GET /configs` | Returns runtime config and display fields | Populates `etag-support`, `geodata-mode`, `geodata-loader`, `geosite-matcher`, `geox-url` (`geo-ip: ""`, `mmdb`, `asn`, `geo-site`), `tun` (including `stack:"gvisor"`, and `inet4-address`/`inet6-address`/`mtu`/`strict-route`/`route-address`/`route-exclude-address`/`congestion-controller`/`udp-timeout`/`disable-icmp-forwarding`/`include-interface`/`exclude-interface`/`include-uid`/`exclude-uid`/`exclude-src-port`/`exclude-dst-port` when set, omitted while unset as mihomo's `omitempty` writes them); the top-level empty lists (`authentication`, `skip-auth-prefixes`, `lan-allowed-ips`, `lan-disallowed-ips`) serialize as `null`; does not echo `secret`/`external-controller` | Aligned |
| `PATCH /configs` | Hot-updates runtime parameters | Supports `mode`, `log-level`, `ipv6`, `allow-lan`, `bind-address`, `lan-allowed-ips`/`lan-disallowed-ips`, all ports, `skip-auth-prefixes`, `authentication`, `unified-delay`, `geo-auto-update`, `geo-update-interval`, `geox-url`, `global-ua`, `routing-mark`, `keep-alive-*`, `disable-keep-alive`, `interface-name`, `sniffing`, `tcp-concurrent`, `find-process-mode`, and standalone-mode `tun`; unsupported listener definition keys and `tun.auto-redirect`/`endpoint-independent-nat` are ignored with a warning, `tun.stack` is silently ignored, and remaining fields take effect as normal; non-empty `geox-url.geo-ip`/`geoip` is ignored with a warning without overwriting `mmdb` (empty string is ignored silently so `GET` -> `PATCH` round-trips cleanly); `geo-update-interval <= 0` or out-of-range values are rejected directly with `400` (RPC likewise returns `invalid_params`); failed TUN changes roll back parameters and set `tun.enable` to `false` | Aligned / Intentional Difference |
| `PUT /configs` | Reloads config (supports `path`/`payload`/empty object) | Supported in standalone mode; `path` supports inside the home directory and non-elevated `SAFE_PATHS` (read-only, forbidding symlinks and `..` traversal) and is loaded in place without overwriting `<home>/config.yaml`; a `payload` replaces `<home>/config.yaml` once it validates and later reloads read it back; `?force=true` reapplies controller settings (subject to CLI/env overrides) while gracefully draining in-flight HTTP responses before rebinding; returns `405` in embedded mode | Aligned / Intentional Difference |
| `GET/PUT/DELETE /proxies`, `GET /group`, and latency testing | Proxy list, node switching, unpinning, health checks (OpenClash startup liveness probe depends on `/group`) | Aligned; `GET /group/:name/delay` is capped at 10 concurrent probes per request with timeout applied per probe (unlike mihomo's unbounded concurrency) | Aligned / Intentional Difference |
| `GET /rules?offset=&limit=`, `PATCH /rules/disable` | Paginated rule queries (absolute `index`) and enable/disable by index | Aligned; `size` is always `-1`, and `hitAt`/`missAt` are whole-second local-time RFC3339 timestamps (Go's zero time when never hit/missed; on Windows the offset in force now is written, the instant unchanged) | Aligned / Intentional Difference |
| `GET /traffic`, `GET /memory`, `GET /logs`, `GET /connections`, `DELETE /connections[/:id]` | WebSocket/streaming telemetry and connection management | Aligned; connection IDs use reversible UUID v4 format, and `DELETE /connections/:id` accepts both UUID and legacy decimal IDs | Aligned |
| `GET /dns/query` | DNS diagnostic query (`name`, `type`) | Aligned | Aligned |
| `GET/PUT /providers/proxies`, `GET/PUT /providers/rules` | Proxy/rule provider listing, updates, and health checks | Aligned; concurrent manual updates are rejected when a fetch is already in progress (no overlapping writes) | Aligned / Intentional Difference |
| `POST /cache/fakeip/flush`, `POST /cache/dns/flush`, `POST /cache/smart/flush` | Clears Fake-IP, DNS, and Smart statistics caches, returning `204` | All three endpoints are genuinely implemented (`smart/flush` clears site affinity, node failure/latency penalties, and pending faults across all smart groups and advances the epoch without triggering an extra full-probe sweep); wrong HTTP methods all return `405` | Aligned |
| `POST /restart` | Reload and restart | In standalone mode, reloads the startup config, closes all connections, and clears the DNS cache, returning `200 {"status":"ok"}` (in-process soft restart rather than `exec`ing a new process); returns `405` in embedded mode | Intentional Difference |
| `POST /upgrade`, `POST /upgrade/ui`, `POST /upgrade/geo` | Online upgrade of core, UI, and Geo databases | `/upgrade/geo` (and `/configs/geo`) is aligned and returns `204`; `/upgrade` and `/upgrade/ui` are deliberately disabled and return **`403 Forbidden`** (to prevent bypassing controlled deployment scripts) | Intentional Difference |
| `GET/HEAD /ui` and `/ui/*` | Static dashboard hosting (`external-ui` / `external-ui-name`) | Serves static files without authentication, supporting relative paths inside home and non-elevated `SAFE_PATHS`; forbids symlinks, rejects the home root directory and filesystem root, forbids `.env`/`*.yaml`/`*.yml`/`*.pem`/`*.key`/`selected.bin`/`cache.db`, with a 16 MiB per-file limit | Aligned / Intentional Difference |
| `/debug`, `/storage` | Debug and storage endpoints | Not implemented; returns `501 Not Implemented` | Intentional Difference |
| Binding non-loopback address without `secret` | mihomo only logs a warning and continues listening without authentication | Refuses by default to bind a non-loopback address without a `secret` (including whitespace-only secrets); requires configuring `secret` or explicitly setting `CONCORD_ALLOW_INSECURE_CONTROLLER=1` | Intentional Difference |
| Live dashboard compatibility | metacubexd / zashboard / yacd / OpenClash LuCI | Has not yet been integrated end-to-end with real browser dashboards and LuCI | Unverified |

---

## 6. Port Conventions

| Contract Item | OpenClash Default Ports | Concord Current Status | Status |
|---|---|---|---|
| Redir / TProxy / Mixed / DNS / External Controller ports | `7892` (Redir), `7895` (TProxy), `7893` (Mixed), `7874` (DNS), `9090` (Controller) | All configured via standard YAML keys; setting a port to `0` disables the corresponding listener; supports hot-updating ports via `PATCH /configs` | Aligned |
| Real router concurrent port binding and firewall integration | nftables / iptables rules redirect traffic to the ports above | Has not yet been tested on a physical OpenWrt device together with OpenClash firewall rules | Unverified |

---

## 7. Transparent Proxy (Redir / TProxy / TUN)

| Contract Item | OpenClash / mihomo Convention | Concord Current Status | Status |
|---|---|---|---|
| Redir TCP (`redir-port`) | `SO_ORIGINAL_DST` recovers original destination address | IPv4/IPv6 `original_dst` retrieval and failure warning implemented; unit tests pass | Aligned (code) / Unverified (real device) |
| TProxy TCP / UDP (`tproxy-port`) | `IP_TRANSPARENT` + UDP original destination recovery | IPv4/IPv6 `IP_TRANSPARENT`, UDP original destination recovery, and IPv4/IPv6 DSCP passthrough (`IP_RECVTOS`/`IPV6_RECVTCLASS`) implemented; real-device data plane untested | Aligned (code) / Unverified (real device) |
| TUN (`utun`, fwmark `0x162`, table `0x162`) | Supports gvisor/system/mixed stacks and policy routing | Always uses built-in userspace network stack (`sing-tun` semantics), silently ignoring `tun.stack`; supports `device`/`inet4-address`/`inet6-address`/`auto-route`/`auto-detect-interface`/`dns-hijack`/`mtu`/`strict-route`/`route-address`/`route-exclude-address`/`congestion-controller`/`udp-timeout`/`disable-icmp-forwarding`/`include-interface`/`exclude-interface`/`include-uid`/`exclude-uid`/`exclude-src-port`/`exclude-dst-port`; failed TUN parameter hot-updates automatically roll back and set `tun.enable=false` | Intentional Difference (single stack) / Unverified (real device) |
| Advanced TUN Linux filtering/redirection keys | `auto-redirect`, `route-address-set`, `include/exclude-uid-range`, `mac-address`, etc. | `auto-redirect: true` is ignored with a warning (`auto-redirect: false` at info); on desktop Linux when `auto-route`+`auto-redirect` are enabled, `route-address-set` is ignored with a warning; `iptables` key is ignored with an info log (firewall is managed by OpenClash init) | Intentional Difference |
| Router local-host proxying, IPv4/IPv6 TUN throughput, post-restart/failure firewall cleanup | Full OpenClash transparent proxy pipeline | Data plane and firewall cleanup verification have not yet been performed on a physical OpenWrt device | Unverified |

---

## 8. DNS

| Contract Item | OpenClash / mihomo Convention | Concord Current Status | Status |
|---|---|---|---|
| `fake-ip` (`198.18.0.1/16`) and `redir-host` | Supports Fake-IP pool and Redir-Host resolution | Implemented; `profile.store-fake-ip` caps in-memory entries at 65,536 per pool and batch-flushes to `fake-ip.cache`/`fake-ip6.cache` every 5 minutes (not bbolt `cache.db`) | Intentional Difference (persistence) / Unverified (real device) |
| `dns.fake-ip-filter` defaults | mihomo defaults include the misspelled `msftnsci.com` and `msftconnecttest.com` | 5-entry superset: includes both the correct spelling `msftncsi.com` and the compatibility spelling `msftnsci.com` | Aligned |
| `dns.fallback-filter` defaults and missing-MMDB behavior | Defaults to `{geoip: true, geoip-code: "CN"}`; auto-downloads or fails when MMDB is missing | Defaults aligned; when MMDB is missing and a fallback GeoIP filter needs it, the apply fetches it and reports the outcome, without rejecting config load; if the fetch fails the filter stays lazy and takes effect once the MMDB is written to disk via `/upgrade/geo` or auto-update | Aligned / Intentional Difference |
| `dhcp://<iface>` upstream | mihomo sends DHCP probes itself | Reads OS files (`/tmp/resolv.conf.d/resolv.conf.<iface>`, `resolv.conf.auto`, systemd/NM), filtering loopback and `0.0.0.0`/`::`/mapped loopback to prevent loops, and **intentionally does not read `/etc/resolv.conf`**; returns an explicit error on an empty list without falling back to `default-nameserver`; list is cached for 5 minutes and invalidated on cache flush; no real DHCP interaction | Intentional Difference / Unverified (real-device netifd layout) |
| PATCH hot-updating DNS upstream socket options | `interface-name`/`routing-mark`/`keep-alive`/`tcp-concurrent` | Affects only new outbound dials; already-created DNS upstream sockets retain their build-time `SockOpts` | Intentional Difference |
| DNSmasq takeover and restoration | OpenClash hijacks on start and restores on stop | Requires live verification on a physical OpenWrt device to confirm no upstream address pointing to the stopped core remains after stop/failure | Unverified |

---

## 9. Build, Upgrade, and Rollback

| Contract Item | OpenClash / mihomo Convention | Concord Current Status | Status |
|---|---|---|---|
| Static musl release assets | OpenWrt aarch64 / x86_64 static binaries | `.github/workflows/release.yaml` adds `aarch64-unknown-linux-musl` and `x86_64-unknown-linux-musl` (`profile.openwrt` thin LTO, `jemalloc` `LG_PAGE=12`, no `PT_INTERP` / `DT_NEEDED`), producing both `concord-v<ver>-<target>{,.tar.gz}` and bare binary `clash_meta-<arch>-musl` plus dynamic `SHA256SUMS` (draft release) | Aligned (v0.2.2 CI released) / Unverified (real device) |
| Standalone install/upgrade and rollback script | Does not reuse OpenClash's native `openclash_core.sh` (to prevent automatic overwrite back to Mihomo) | Provides POSIX `sh` (`set -eu`) script `scripts/openclash-install.sh`: downloads the latest release's `clash_meta-<arch>-musl` and verifies `SHA256SUMS`, compares the 3rd field of `-v` for upgrade-only (rejects if unparseable), backs up the old binary, passes `-v` and `-t -d /etc/openclash` before atomically replacing and creating the `/etc/openclash/clash` symlink, automatically rolls back with zero extra disk space on failure or interruption, and **does not automatically restart OpenClash** | Aligned (v0.2.2 CI released) / Unverified (real device) |
| OpenClash auto-update overwrite protection | Disable OpenClash's built-in Meta core auto-update | Core auto-update must be disabled in router settings; all upgrades go through `scripts/openclash-install.sh` | Intentional Difference |
| Binary size and router Flash footprint | mihomo is typically ~20–30 MiB | `profile.openwrt` (thin LTO) aarch64 static build is ~47 MiB; remaining storage and RAM headroom must be confirmed on the target router | Unverified |

---

## 10. Summary of Known Unverified Items (Mandatory Before Production)

1. **OpenWrt Real-Device Matrix (GL-MT3000 / MT7981 / 512MB RAM)**:
   - Real-device execution, peak memory usage, and Flash footprint of the static `aarch64-unknown-linux-musl` build.
   - `pidof clash`, `ubus call service list '{"name":"openclash"}'`, procd `SIGTERM` stop, and `SIGHUP` reload.
   - Redir TCP, TProxy TCP/UDP, TUN IPv4/IPv6 (`utun` / fwmark `0x162` / table `0x162`), router local-host proxying, Fake-IP / Redir-Host DNS, DNSmasq takeover and failure cleanup, and live `netifd` `/tmp/resolv.conf.d/` testing.
2. **Dashboard and LuCI Integration Testing**:
   - Actual interactive behavior of metacubexd, zashboard, yacd, and OpenClash LuCI against `/version`, `/group`, `/configs` (GET/PATCH/PUT), `/rules?offset=&limit=`, UUID connection IDs, `/cache/*/flush`, `/restart`, `/ui`, and `403` `/upgrade`.
3. **Tailscale (`tsnet`)**:
   - Neither local scripts nor CI static musl builds include a Go/cgo toolchain, so `libconcord_tsnet.so` is not compiled in (`dlopen` on-demand loading design); enabling `mesh.tailscale` on OpenWrt requires separately building the matching musl shared library and verifying it on device.
4. **UDP Loopback Tests in Restricted Sandbox Environments**:
   - The development sandbox disallows UDP bind (`Operation not permitted`), so loopback UDP exchange tests in `concord-dns` and certain UDP unit tests in `concord-inbound`/`concord-platform` must be re-run on a Linux host or physical device that permits UDP.
