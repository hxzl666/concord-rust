# Concord

Concord is a proxy core written in Rust: it reads Clash configurations, routes traffic by rules through proxy groups to outbound protocols, and can run standalone or be embedded in applications via its control API. It also integrates with OpenClash and can replace mihomo as the `clash_meta` core—however, the full real-hardware matrix has not yet been fully verified, so it is **not claimed to be "seamlessly complete"**; see [docs/OPENCLASH.md](docs/OPENCLASH.md) for differences and unverified items.

## Features

- **Clash configuration with stricter handling**: rules, proxy groups (including `smart`), providers, and DNS. Nodes that cannot be built or are unsupported are isolated with structured warnings (`concord -t`) instead of breaking the entire configuration; configuration load failures fail closed rather than falling back to direct connections and leaking traffic.
- **HTTPS interception (MITM) and module compatibility** (not in mihomo): optional MITM for specified hosts, header/URL/body rewriting (`jq` filters, Map Local, request body mocking), QuickJS scripts (`http-request`, `http-response`, `rule`, `dns`), `URL-REGEX`/`USER-AGENT`/`SCRIPT` rules, REJECT variants, and native reading of Surge `.sgmodule`, Loon plugins, Quantumult X snippets, and Stash `.stoverride`.
- **Protocol coverage and server inbounds**: outbounds include Shadowsocks, ShadowsocksR, VMess, VLESS+REALITY, Trojan, AnyTLS, Snell (up to v6), Hysteria, Hysteria2, TUIC, ShadowQUIC, mieru, WireGuard (including AmneziaWG options), OpenVPN, MASQUE, Tailscale, NaiveProxy, Gost relay, SSH, SOCKS5, and HTTP; transports include WebSocket, gRPC, HTTP/2, HTTPUpgrade, xhttp, ShadowTLS, JLS, gost-plugin, and sing-mux; supports ECH and browser TLS fingerprints. The same executable can also run protocol server inbounds (`listeners`: Shadowsocks, VMess, VLESS+Vision, Trojan, AnyTLS, TUIC, Hysteria2+masquerade, ShadowTLS v1–v3, sing-mux, Mux.Cool).
- **Built-in TUN**: comes with a Rust userspace TCP/IP stack (CUBIC/Reno/BBR) for macOS/Linux/Windows/Android; also includes mixed, HTTP, SOCKS, redirect, and TProxy listeners.
- **Control and embedding API**: JSON-RPC 2.0 (including real-time streams, see [`schema/api.json`](schema/api.json)) and Clash REST API (dashboards such as metacubexd, zashboard, yacd, etc.).

## Performance

Published benchmark comparisons against the Go cores mihomo and `sing-box`, methodology, and uncovered areas are in [docs/performance.md](docs/performance.md). Numbers are measured on specific platforms/paths and are not guarantees for all scenarios.

## Download (v0.2.2)

Download `SHA256SUMS` and the matching build from [Releases](https://github.com/hxzl666/concord-rust/releases), and verify the SHA256 checksum matches before use (Linux/macOS: `shasum -a 256 <file>`; Windows: `Get-FileHash <file> -Algorithm SHA256`).

| Platform | Asset | Notes |
|---|---|---|
| Linux x86_64 / aarch64 | `concord-v0.2.2-<arch>-unknown-linux-gnu{,.tar.gz}` | glibc build |
| Linux x86_64 / aarch64 | `concord-v0.2.2-<arch>-unknown-linux-musl{,.tar.gz}` | Static musl build (OpenWrt profile) |
| OpenWrt / OpenClash | `clash_meta-aarch64-musl`, `clash_meta-x86_64-musl` | Raw binary, installed to `/etc/openclash/core/clash_meta` |
| Windows x86_64 / aarch64 | `concord-v0.2.2-<arch>-pc-windows-msvc{.exe,.zip}` | |
| macOS x86_64 | `concord-v0.2.2-x86_64-apple-darwin{,.tar.gz}` | macOS 13+; arm64 asset may be missing if the macOS arm64 runner is unavailable |

Binaries are unsigned and macOS builds are not notarized; files downloaded via a browser must have quarantine removed first: `xattr -d com.apple.quarantine <file>`. On Linux/macOS, run `chmod +x <file>` after downloading. When an archive includes the Tailscale library, it must stay in the same directory as the executable (its hash is verified); musl/OpenClash builds do not compile in Tailscale (`tsnet`), so `mesh.tailscale` is unavailable on routers. Android `libconcord.so` is built with the NDK by embedding apps and is not in release assets. See [CHANGELOG.md](CHANGELOG.md) for changes across versions.

## Replacing mihomo in OpenClash

```sh
# On the router (requires GitHub access; or download the script first and copy it over)
wget -O /tmp/openclash-install.sh https://raw.githubusercontent.com/hxzl666/concord-rust/main/scripts/openclash-install.sh
sh /tmp/openclash-install.sh
```

The script downloads `clash_meta-<arch>-musl` from the latest release, verifies SHA256, only upgrades (never downgrades), backs up the old core, atomically replaces the binary and creates the `/etc/openclash/clash` symlink after `-v` and `-t -d /etc/openclash` pass validation, automatically rolls back on failure/interruption, and **does not automatically restart OpenClash** (the script prints the restart command). Please also disable OpenClash's built-in automatic Meta core updates to avoid being overwritten back to mihomo.

Aligned items: version number in the 3rd field of `-v`, `-d/-f/-t`, SIGHUP/SIGTERM, fail-closed on rejected config, common PATCH /configs fields, `/version` meta:true, `/group`, cache fakeip/dns/smart flush.
Intentional differences: `/upgrade` returns 403 (use the install script), `iptables`/`tun.auto-redirect` are ignored (firewall is managed by OpenClash).
Full list of differences: [docs/OPENCLASH.md](docs/OPENCLASH.md).

### Unverified Checklist (Must Pass Before Production)

- MT3000 (MT7981/512MB) real-hardware matrix: Redir/TProxy/TUN × fake-ip/redir-host, DNS hijacking and recovery, procd/`pidof clash`, peak memory usage, and Flash footprint (aarch64 static build is ~47 MiB).
- Hands-on integration testing with OpenClash LuCI and metacubexd/zashboard/yacd dashboards.
- Tailscale (`tsnet`) is not compiled into musl builds; `mesh.tailscale` is unavailable on routers.
- 72h soak test; macOS arm64 asset availability (see table above).

## Build and Run

```sh
git clone https://github.com/hxzl666/concord-rust
cd concord-rust
cargo build --release -p concord-desktop
target/release/concord run -c config.yaml
```

| Flag | Description |
|---|---|
| `-c`, `--config <file>` | Clash configuration (defaults to `config.yaml` in the home directory) |
| `-d`, `--directory <dir>` | Home directory (defaults to `~/.config/concord`) |
| `-t` | Validate configuration and output JSON warnings only, without running |
| `-h`, `--help` | Help |

See [docs/usage.md](docs/usage.md) for Windows builds, server mode, home directory, geodata, reloading, and dashboards.
See [docs/compatibility.md](docs/compatibility.md) for user-visible differences from mihomo.

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). Code and designs taken from other projects are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
