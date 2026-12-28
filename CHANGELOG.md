# Changelog

## 0.2.1

### Controller Shape Fixes

- `GET /configs` now uses mihomo's `geox-url` keys (`geo-ip`/`mmdb`/`asn`/`geo-site`) and omits zero-value
  `tun.mtu`/`tun.strict-route` plus unimplemented `tun.auto-redirect`, matching mihomo's display shape.
- Sparse connection records omit `dscp` when it is zero; non-zero values still serialize.
- Resource downloads go `DIRECT` unless a proxy is named; an explicit group `interval: 0` (any key case)
  disables the group's own periodic checks instead of defaulting to 300.
- Handed-over system DNS servers win over platform DHCP upstreams; a DNS fallback GeoIP filter fetches the
  MMDB it needs and reports the outcome.
- A `PUT /configs` payload replaces the working `config.yaml` and is what later reloads read; an inline
  startup profile still never touches it.
- Groups: a plain `select` without `url:` is not health-gated, while a `select` with `url:` refuses when all
  members are dead; an all-dead `url-test`/`fallback`/`load-balance`/`smart` group dials a dead proxy but
  refuses a direct exit; a smart group's first choice stands until ejection; a barred flow through a group
  holding `TAILSCALE` reports the barred node.

## 0.2.0

### OpenClash Compatibility & Fixes

- Added `POST /cache/smart/flush` to clear smart-group learned state (site affinities, node failure/latency
  penalties, pending failures and sticky defaults) without firing probes.
- Fixed TUN live-patch failure state handling: failed TUN parameter changes now roll back patched TUN fields and
  report `tun.enable: false`.
- Enforced positive `u32` validation on `geo-update-interval` across both Controller `PATCH /configs` (`400`) and
  RPC `config.patch` (`invalid_params`).
- Added static Linux musl (`aarch64-unknown-linux-musl` and `x86_64-unknown-linux-musl`, OpenWrt profile) release
  builds with `clash_meta-<arch>-musl` assets and dynamic checksum verification.
- Added `scripts/openclash-install.sh` (POSIX `sh`) for verified, upgrade-only installation and rollback on OpenWrt,
  and documented the full OpenClash compatibility matrix in `docs/OPENCLASH.md`.

## 0.1.0

### Features

- First release. The [README](README.md) describes what Concord does, the platforms it runs on and how to download
  and verify it.
