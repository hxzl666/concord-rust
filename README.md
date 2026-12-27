# Concord

Concord 是用 Rust 写的代理内核：读 Clash 配置，按规则经代理组路由到出站协议，可独立运行，也可经控制 API
嵌入应用。它同时对接 OpenClash，可作为 `clash_meta` 内核替换 mihomo——但真机全矩阵尚未验证完，
**不称"无缝完成"**，差异与未验项见 [docs/OPENCLASH.md](docs/OPENCLASH.md)。

## 功能

- **Clash 配置与更严格的处理**：规则、代理组（含 `smart`）、providers、DNS。无法构建或不支持的节点会被
  隔离并给出结构化警告（`concord -t`），不拖垮整份配置；配置加载失败 fail-closed，不回落直连泄漏。
- **HTTPS 拦截（MITM）与模块兼容**（mihomo 无）：对指定主机可选 MITM，header/URL/body 改写
  （`jq` 过滤、Map Local、请求体 mock）、QuickJS 脚本（`http-request`、`http-response`、`rule`、`dns`）、
  `URL-REGEX`/`USER-AGENT`/`SCRIPT` 规则、REJECT 变体，原生读 Surge `.sgmodule`、Loon 插件、
  Quantumult X 片段与 Stash `.stoverride`。
- **协议覆盖与服务端入站**：出站 Shadowsocks、ShadowsocksR、VMess、VLESS+REALITY、Trojan、AnyTLS、
  Snell（至 v6）、Hysteria、Hysteria2、TUIC、ShadowQUIC、mieru、WireGuard（含 AmneziaWG 选项）、
  OpenVPN、MASQUE、Tailscale、NaiveProxy、Gost relay、SSH、SOCKS5、HTTP；传输 WebSocket、gRPC、
  HTTP/2、HTTPUpgrade、xhttp、ShadowTLS、JLS、gost-plugin、sing-mux；支持 ECH 与浏览器 TLS 指纹。
  同一可执行文件也可跑协议服务端入站（`listeners`：Shadowsocks、VMess、VLESS+Vision、Trojan、AnyTLS、
  TUIC、Hysteria2+masquerade、ShadowTLS v1–v3、sing-mux、Mux.Cool）。
- **内置 TUN**：自带 Rust 用户态 TCP/IP 栈（CUBIC/Reno/BBR），macOS/Linux/Windows/Android；
  另有 mixed、HTTP、SOCKS、redirect、TProxy 监听。
- **控制与嵌入 API**：JSON-RPC 2.0（含实时流，见 [`schema/api.json`](schema/api.json)）与 Clash REST API
  （metacubexd、zashboard、yacd 等面板）。

## 性能

与 Go 内核 mihomo、`sing-box` 的已发布基准对比、方法与未覆盖项见 [docs/performance.md](docs/performance.md)。
数字是特定平台/路径的实测，不是所有场景的承诺。

## 下载（v0.2.0）

从 [Releases](https://github.com/hxzl666/concord-rust/releases) 下载 `SHA256SUMS` 与对应构建，
校验 SHA256 一致后再用（Linux/macOS：`shasum -a 256 <file>`；Windows：`Get-FileHash <file> -Algorithm SHA256`）。

| 平台 | 资产 | 说明 |
|---|---|---|
| Linux x86_64 / aarch64 | `concord-v0.2.0-<arch>-unknown-linux-gnu{,.tar.gz}` | glibc 构建 |
| Linux x86_64 / aarch64 | `concord-v0.2.0-<arch>-unknown-linux-musl{,.tar.gz}` | 静态 musl 构建（OpenWrt profile） |
| OpenWrt / OpenClash | `clash_meta-aarch64-musl`、`clash_meta-x86_64-musl` | 裸二进制，装到 `/etc/openclash/core/clash_meta` |
| Windows x86_64 / aarch64 | `concord-v0.2.0-<arch>-pc-windows-msvc{.exe,.zip}` | |
| macOS x86_64 | `concord-v0.2.0-x86_64-apple-darwin{,.tar.gz}` | macOS 13+；**arm64 资产 v0.2.0 缺失**（CI runner 排队取消） |

二进制未签名，macOS 未公证；浏览器下载的文件需先去隔离：`xattr -d com.apple.quarantine <file>`。
Linux/macOS 下载后 `chmod +x <file>`。压缩包内含 Tailscale 库时须与可执行文件同目录（会校验其哈希）；
musl/OpenClash 构建未编入 Tailscale（`tsnet`），`mesh.tailscale` 在路由器上不可用。
Android `libconcord.so` 由嵌入应用用 NDK 构建，不在 release 资产内。
各版变更见 [CHANGELOG.md](CHANGELOG.md)。

## OpenClash 替换 mihomo

```sh
# 路由器上（需能访问 GitHub；或先下载脚本拷过去）
wget -O /tmp/openclash-install.sh https://raw.githubusercontent.com/hxzl666/concord-rust/main/scripts/openclash-install.sh
sh /tmp/openclash-install.sh
```

脚本从最新 release 下载 `clash_meta-<arch>-musl`，SHA256 校验、只升不降、备份旧内核、
`-v` 与 `-t -d /etc/openclash` 验证通过后原子替换并建 `/etc/openclash/clash` 软链接，
失败/中断自动回滚，**不自动重启 OpenClash**（脚本会打印重启命令）。
请同时关闭 OpenClash 内置 Meta 内核自动更新，避免被覆盖回 mihomo。

对齐项：`-v` 第 3 字段版本号、`-d/-f/-t`、SIGHUP/SIGTERM、配置被拒 fail-closed、
PATCH /configs 常用字段、`/version` meta:true、`/group`、cache fakeip/dns/smart flush。
刻意差异：`/upgrade` 返 403（走安装脚本）、`iptables`/`tun.auto-redirect` 忽略（防火墙归 OpenClash 管）。
完整差异清单：[docs/OPENCLASH.md](docs/OPENCLASH.md)。

### 未验清单（上生产前必过）

- MT3000（MT7981/512MB）真机矩阵：Redir/TProxy/TUN × fake-ip/redir-host、DNS 劫持与恢复、
  procd/`pidof clash`、内存峰值与 Flash 占用（aarch64 静态构建约 47 MiB）。
- OpenClash LuCI 与 metacubexd/zashboard/yacd 面板实操联调。
- Tailscale（`tsnet`）未编入 musl 构建，路由器上 `mesh.tailscale` 不可用。
- 72h 长跑；macOS arm64 资产缺失（见上表）。

## 构建与运行

```sh
git clone https://github.com/hxzl666/concord-rust
cd concord-rust
cargo build --release -p concord-desktop
target/release/concord run -c config.yaml
```

| 参数 | 含义 |
|---|---|
| `-c`、`--config <file>` | Clash 配置（默认 home 目录下 `config.yaml`） |
| `-d`、`--directory <dir>` | home 目录（默认 `~/.config/concord`） |
| `-t` | 只校验配置并输出 JSON 警告，不运行 |
| `-h`、`--help` | 帮助 |

Windows 构建、服务端运行、home 目录、geodata、重载与面板见 [docs/usage.md](docs/usage.md)。
与 mihomo 的用户可见差异见 [docs/compatibility.md](docs/compatibility.md)。

## 许可

GPL-3.0-or-later，见 [LICENSE](LICENSE)。取自其他项目的代码与设计见
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
