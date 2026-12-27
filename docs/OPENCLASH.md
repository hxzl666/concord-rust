# Concord × OpenClash 替换契约与差异清单

> **当前状态：有条件可替换（尚未完成真机全矩阵验证，不称“无缝完成”）。**
> Concord 已在静态 musl 构建、CLI/信号契约、REST API 契约、fail-closed 安全边界与升级回滚脚本上对接 OpenClash；但 OpenWrt 真机数据面（GL-MT3000 透明代理/TUN/DNS/512MB 内存）、真实面板联调及 Tailscale (`tsnet`) 仍属**未验**项，必须在非生产真机通过验收后方可切入生产。

状态图例：
- **已对齐**：代码与自动化定向测试已对齐 OpenClash / mihomo 契约。
- **刻意差异**：Concord 主动保留的安全或架构差异（不拟弱化）。
- **未验**：尚缺真机硬件、真实面板或外部环境实测验证。

---

## 1. 路径、命名与进程识别

| 契约项 | OpenClash / mihomo 约定 | Concord 现状 | 状态 |
|---|---|---|---|
| 内核二进制路径 | `/etc/openclash/core/clash_meta` | 静态 musl 资产发布为 `clash_meta-<arch>-musl`，`scripts/openclash-install.sh` 安装到 `/etc/openclash/core/clash_meta` | 已对齐 |
| 兼容软链接 | `/etc/openclash/clash -> /etc/openclash/core/clash_meta` | 安装脚本原子创建并校验 `/etc/openclash/clash` 软链接 | 已对齐 |
| `pidof clash` 与 procd 进程识别 | OpenClash 依赖 `pidof clash` 与 `ubus call service list` 判断存活 | 通过 `/etc/openclash/clash` 软链接调用时 `argv[0]` 为 `clash`，但 OpenWrt 真机 BusyBox `pidof`/procd 实测尚未执行 | 未验 |
| 工作目录与相对路径 | `-d /etc/openclash`，配置中外部 GeoIP/GeoSite/MMDB、规则集、代理集可使用相对路径 | 支持 `-d` 指定 home 目录并解析相对路径；GeoIP 仅读 MMDB（不读 `GeoIP.dat`） | 已对齐 |
| `SAFE_PATHS` 目录外只读文件 | mihomo 通过 `SAFE_PATHS` 允许访问 home 外目录且跟随符号链接 | 非提权状态下，`external-ui`、文件型 proxy/rule provider、证书与 profile 文件读取支持 `SAFE_PATHS`；**拒绝写操作、禁止 `..` 越界、拒绝任何符号链接**；`PUT /configs` 的 `path` 仍仅限 home 目录 | 刻意差异 |
| `root`/`nogroup` procd 运行环境 | OpenClash init 脚本以 `root`/`nogroup` 启动 | 需在目标 OpenWrt 固件与 procd 环境下实测权限与 `HomeDir` 校验 | 未验 |

---

## 2. `-v` 版本输出

| 契约项 | OpenClash / mihomo 约定 | Concord 现状 | 状态 |
|---|---|---|---|
| `-v` / `--version` 输出格式 | `Mihomo Meta <version> <os> <arch> ...`，OpenClash `coremetacv()` 取第 3 字段并识别 `Meta` | 输出 `Mihomo Meta v1.19.0-concord-0.2.0 <os> <arch> (concord v0.2.0)`，第 3 字段为 `v1.19.0-concord-0.2.0` | 已对齐 |
| 版本覆写环境变量 | — | 支持 `CONCORD_FAKE_VERSION` 覆写第 3 字段（默认不设） | 已对齐 |
| OpenClash LuCI 周期调用 `-v` | 主页/状态页会调用 `clash_meta -v` | `-v` 仅打印字符串后立即退出，不加载配置或初始化运行时；OpenWrt 真实 LuCI 页面识别尚未上机验证 | 未验 |

---

## 3. 启动参数与环境变量

| 契约项 | OpenClash / mihomo 约定 | Concord 现状 | 状态 |
|---|---|---|---|
| 核心参数 `-d` / `-f` / `-c` / `--config` | Go `flag` 风格（`-flag val` / `-flag=val` / `--flag`），顺序无关 | 完整支持 `-d`/`--directory`、`-f`/`-c`/`--config`，默认 `<dir>/config.yaml` | 已对齐 |
| 配置检验 `-t` | `-t -d /etc/openclash -f <file>`，成功退出 0，失败退出 1 | 已支持 `-t` 与 `-t -d <dir>`（默认检 `<dir>/config.yaml`），失败返回非零退出码；兼容 `--json`、`--android` | 已对齐 |
| 内联配置与覆写参数 | `-config <base64>`、`-ext-ctl`、`-ext-ui`、`-secret`、`-age-secret-key` 及对应 `CLASH_*` 环境变量 | 已支持，且 CLI 参数优先级高于环境变量与 YAML，reload/SIGHUP 时保留覆写 | 已对齐 |
| `-m` (`geodata-mode`) | 切换 dat/mmdb 加载模式 | 接受 `-m` 并记 warning；Concord 始终使用原生 MMDB + GeoSite.dat | 刻意差异 |
| `-ext-ctl-unix` / `-ext-ctl-tls` / `-ext-ctl-pipe` | 开启 Unix Socket / TLS / Named Pipe 控制器 | 仅支持纯 TCP `-ext-ctl`；`-t` 下报 warning，运行模式下显式 fail-fast 退出 1 | 刻意差异 |
| 内存看门狗扩展参数 | mihomo 无此参数 | Concord 扩展：`--memory-watchdog`、`--memory-limit`、`--memory-safety-margin`、`--memory-report-only`（默认关闭） | 刻意差异 |

---

## 4. 信号与生命周期

| 契约项 | OpenClash / mihomo 约定 | Concord 现状 | 状态 |
|---|---|---|---|
| `SIGHUP` 热重载 | 重读启动配置；失败时保留旧运行配置 | 支持 `SIGHUP` 重读源配置（不覆写 `<home>/config.yaml`）；解析或构建失败时保留当前运行配置 | 已对齐 |
| `SIGTERM` / `SIGINT` 优雅退出 | procd 停止时发送 `SIGTERM`，释放端口与 TUN | 捕获终止信号，先停 controller 再优雅关闭引擎、监听端口、DNS 与 TUN 设备 | 已对齐 |
| 配置失败 fail-closed | mihomo 部分错误场景可能回落直连或放行 | 启动/加载配置失败返回非零退出码；内置空配置拒绝所有应用流量（`refuse_all`），仅放行核心自身 bootstrap 连接 | 刻意差异 |
| Ruby YAML 覆写后的真实 OpenClash 配置加载 | OpenClash 启动前经 Ruby 脚本改写配置 | 尚未在真机加载 OpenClash 实时生成的完整配置并压测 procd respawn | 未验 |

---

## 5. REST / WebSocket API

| 契约项 | OpenClash / mihomo 约定 | Concord 现状 | 状态 |
|---|---|---|---|
| `GET /` 与 `GET /version` | 返回 greeting 与 `{"meta": true, "version": "..."}` | `GET /` 返回 `{"hello":"concord"}`；`GET /version` 返回 `{"meta":true,"version":"v0.2.0"}` | 已对齐 |
| `GET /configs` | 返回运行配置及展示字段 | 补齐 `etag-support`、`geodata-mode`、`geodata-loader`、`geosite-matcher`、`geox-url`（含 `geoip`/`mmdb`/`asn`/`geosite`）、`tun`（含 `stack:"gvisor"`、`mtu`、`strict-route`、`auto-redirect:false`）；空列表序列化为 `null`；不回显 `secret`/`external-controller` | 已对齐 |
| `PATCH /configs` | 热更新运行参数 | 支持 `mode`、`log-level`、`ipv6`、`allow-lan`、`bind-address`、`lan-allowed-ips`/`lan-disallowed-ips`、各端口、`skip-auth-prefixes`、`authentication`、`unified-delay`、`geo-auto-update`、`geo-update-interval`、`geox-url`、`global-ua`、`routing-mark`、`keep-alive-*`、`disable-keep-alive`、`interface-name`、`sniffing`、`tcp-concurrent`、`find-process-mode` 及独立模式 `tun`；不支持的监听定义键与 `tun.auto-redirect`/`endpoint-independent-nat` 警告忽略，`tun.stack` 静默忽略，其余照常生效；`geox-url.geoip` 警告忽略不覆写 `mmdb`；`geo-update-interval <= 0` 或越界直接 `400` 拒收（RPC 同返 `invalid_params`）；TUN 变更失败回滚参数并将 `tun.enable` 置 `false` | 已对齐 / 刻意差异 |
| `PUT /configs` | 重载配置（支持 `path`/`payload`/空对象） | 独立模式支持；`path` 仅限 home 目录内（不读 `SAFE_PATHS`），不覆写 `<home>/config.yaml`；嵌入模式返 `405` | 刻意差异 |
| `GET/PUT/DELETE /proxies`、`GET /group` 及延迟测速 | 代理列表、节点切换、取消固定、健康检查（OpenClash 启动探活依赖 `/group`） | 已对齐；`GET /group/:name/delay` 限每请求 10 并发且超时按单探针计（有别于 mihomo 无上限并发） | 已对齐 / 刻意差异 |
| `GET /rules?offset=&limit=`、`PATCH /rules/disable` | 分页规则查询（绝对 `index`）与按索引启停 | 已对齐；`size` 恒为 `-1`，`hitAt`/`missAt` 为整秒 UTC 时间戳 | 已对齐 / 刻意差异 |
| `GET /traffic`、`GET /memory`、`GET /logs`、`GET /connections`、`DELETE /connections[/:id]` | WebSocket/流式遥测与连接管理 | 已对齐；连接 ID 为可逆 UUID v4 形态，`DELETE /connections/:id` 同时兼容 UUID 与旧十进制 ID | 已对齐 |
| `GET /dns/query` | DNS 诊断查询（`name`、`type`） | 已对齐 | 已对齐 |
| `GET/PUT /providers/proxies`、`GET/PUT /providers/rules` | 代理/规则提供者列表、更新与健康检查 | 已对齐；并发手动更新遇进行中拉取时拒绝（不重叠写） | 已对齐 / 刻意差异 |
| `POST /cache/fakeip/flush`、`POST /cache/dns/flush`、`POST /cache/smart/flush` | 清理 Fake-IP、DNS 与 Smart 统计缓存，返 `204` | 三接口均已真实实现（`smart/flush` 清除所有 smart 组站点亲和、节点失败/延迟惩罚、待决故障并推进 epoch，不额外触发全量探针）；错方法均返 `405` | 已对齐 |
| `POST /restart` | 重载重启 | 独立模式重载启动配置、关闭全部连接并清 DNS 缓存，返 `200 {"status":"ok"}`（进程内软重启，非 `exec` 新进程）；嵌入模式返 `405` | 刻意差异 |
| `POST /upgrade`、`POST /upgrade/ui`、`POST /upgrade/geo` | 在线升级内核、UI 与 Geo 数据库 | `/upgrade/geo`（及 `/configs/geo`）已对齐返 `204`；`/upgrade` 与 `/upgrade/ui` 主动禁用并返 **`403 Forbidden`**（避免绕过受控部署脚本） | 刻意差异 |
| `GET/HEAD /ui` 与 `/ui/*` | 静态面板托管（`external-ui` / `external-ui-name`） | 免鉴权提供静态文件，支持 home 内相对路径与非提权 `SAFE_PATHS`；禁止符号链接、拒绝 home 根目录与文件系统根、禁止 `.env`/`*.yaml`/`*.yml`/`*.pem`/`*.key`/`selected.bin`/`cache.db`，单文件上限 16 MiB | 已对齐 / 刻意差异 |
| `/debug`、`/storage` | 调试与存储端点 | 未实现，返 `501 Not Implemented` | 刻意差异 |
| 非回环地址无 `secret` 绑定 | mihomo 仅警告并继续无鉴权监听 | 默认拒绑非回环无 `secret` 地址（含空白 secret），需配置 `secret` 或显式设置 `CONCORD_ALLOW_INSECURE_CONTROLLER=1` | 刻意差异 |
| 真实面板兼容性 | metacubexd / zashboard / yacd / OpenClash LuCI | 尚未接入真实浏览器面板与 LuCI 做端到端联调 | 未验 |

---

## 6. 端口约定

| 契约项 | OpenClash 默认端口 | Concord 现状 | 状态 |
|---|---|---|---|
| Redir / TProxy / Mixed / DNS / External Controller 端口 | `7892` (Redir)、`7895` (TProxy)、`7893` (Mixed)、`7874` (DNS)、`9090` (Controller) | 全部通过标准 YAML 键配置；端口置 `0` 关闭对应监听器；支持 `PATCH /configs` 热更端口 | 已对齐 |
| 路由器真实并发端口占用与防火墙联动 | nftables / iptables 规则重定向至上述端口 | 尚未在 OpenWrt 真机与 OpenClash 防火墙规则联调 | 未验 |

---

## 7. 透明代理（Redir / TProxy / TUN）

| 契约项 | OpenClash / mihomo 约定 | Concord 现状 | 状态 |
|---|---|---|---|
| Redir TCP (`redir-port`) | `SO_ORIGINAL_DST` 恢复原始目标地址 | 已实现 IPv4/IPv6 `original_dst` 获取与失败告警；单元测试通过 | 已对齐（代码）/ 未验（真机） |
| TProxy TCP / UDP (`tproxy-port`) | `IP_TRANSPARENT` + UDP 原始目标恢复 | 已实现 IPv4/IPv6 `IP_TRANSPARENT` 与 UDP TProxy 准备逻辑；TProxy UDP **不携带 DSCP**；真机数据面未测 | 刻意差异（DSCP）/ 未验（真机） |
| TUN (`utun`、fwmark `0x162`、table `0x162`) | 支持 gvisor/system/mixed 栈与策略路由 | 始终使用自带用户态协议栈（`sing-tun` 语义），`tun.stack` 静默忽略；支持 `device`/`auto-route`/`auto-detect-interface`/`dns-hijack`/`mtu`/`strict-route`；TUN 参数热更失败自动回滚并置 `tun.enable=false` | 刻意差异（单栈）/ 未验（真机） |
| TUN Linux 过滤/重定向高级键 | `auto-redirect`、`route-address-set`、`include/exclude-uid-range`、`mac-address` 等 | `auto-redirect` 记 info 忽略；桌面 Linux 上启用 `auto-route`+`auto-redirect` 时 `route-address-set` 记 warning 忽略；`iptables` 键记 info 忽略（由 OpenClash init 管理防火墙） | 刻意差异 |
| 路由器本机代理、IPv4/IPv6 TUN 吞吐、重启/失败后防火墙清理 | OpenClash 透明代理全链路 | 尚未在 OpenWrt 真机执行数据面与防火墙清理验证 | 未验 |

---

## 8. DNS

| 契约项 | OpenClash / mihomo 约定 | Concord 现状 | 状态 |
|---|---|---|---|
| `fake-ip` (`198.18.0.1/16`) 与 `redir-host` | 支持 Fake-IP 池与 Redir-Host 解析 | 已实现；`profile.store-fake-ip` 内存上限每池 65,536 条并按 5 分钟批量落盘 `fake-ip.cache`/`fake-ip6.cache`（非 bbolt `cache.db`） | 刻意差异（持久化） / 未验（真机） |
| `dns.fake-ip-filter` 默认值 | mihomo 默认含拼错的 `msftnsci.com` 与 `msftconnecttest.com` | 5 条超集：同时包含 `msftncsi.com` 正确拼写与 `msftnsci.com` 兼容拼写 | 已对齐 |
| `dns.fallback-filter` 默认值与缺 MMDB 行为 | 默认 `{geoip: true, geoip-code: "CN"}`；缺 MMDB 时自动下载或失败 | 默认值已对齐；缺 MMDB 时不拒载配置、以惰性 `LazyGeoFallback` 运行并记 error 日志，后续经 `/upgrade/geo` 或自动更新落盘后热生效，**但不触发后台自动下载** | 刻意差异 |
| `dhcp://<iface>` 上游 | mihomo 自行发 DHCP 探测 | 读取 OS 文件（`/tmp/resolv.conf.d/resolv.conf.<iface>`、`resolv.conf.auto`、systemd/NM），过滤 loopback 与 `0.0.0.0`/`::`/映射回环防成环，**故意不读 `/etc/resolv.conf`**；空列表明确报错不回落 `default-nameserver`；列表缓存 5 分钟且随 cache flush 失效；无真实 DHCP 交互 | 刻意差异 / 未验（真机 netifd 布局） |
| PATCH 热更 DNS 上游 socket 选项 | `interface-name`/`routing-mark`/`keep-alive`/`tcp-concurrent` | 仅影响新 outbound 拨号；已建 DNS 上游 socket 沿用构建时 `SockOpts` | 刻意差异 |
| DNSmasq 接管与恢复 | OpenClash 启动劫持、停止恢复 | 需在 OpenWrt 真机实测，确认停止/异常后不残留指向已停内核的上游地址 | 未验 |

---

## 9. 构建、升级与回滚

| 契约项 | OpenClash / mihomo 约定 | Concord 现状 | 状态 |
|---|---|---|---|
| 静态 musl 发布资产 | OpenWrt aarch64 / x86_64 静态二进制 | `.github/workflows/release.yaml` 新增 `aarch64-unknown-linux-musl` 与 `x86_64-unknown-linux-musl`（`profile.openwrt` thin LTO、`jemalloc` `LG_PAGE=12`、无 `PT_INTERP` / `DT_NEEDED`），同时产出 `concord-v<ver>-<target>{,.tar.gz}` 与裸二进制 `clash_meta-<arch>-musl` 及动态 `SHA256SUMS`（draft release） | 已对齐（v0.2.0 CI 已发布）/ 未验（真机） |
| 独立安装/升级与回滚脚本 | 不复用 OpenClash 原生 `openclash_core.sh`（防止被自动覆盖回 Mihomo） | 提供 POSIX `sh` (`set -eu`) 脚本 `scripts/openclash-install.sh`：下载最新 release 的 `clash_meta-<arch>-musl` 与 `SHA256SUMS` 校验、比对 `-v` 第 3 字段只升不降（无法解析则拒绝）、备份旧二进制、先过 `-v` 与 `-t -d /etc/openclash` 才原子替换并建 `/etc/openclash/clash` 软链接、失败或中断自动零额外空间回滚、**不自动重启 OpenClash** | 已对齐（v0.2.0 CI 已发布）/ 未验（真机） |
| OpenClash 自动更新覆盖防护 | 关闭 OpenClash 内置 Meta 内核自动更新 | 需在路由器配置中关闭自动更新内核，统一通过 `scripts/openclash-install.sh` 升级 | 刻意差异 |
| 二进制体积与路由器 Flash 占用 | mihomo 通常 ~20–30 MiB | `profile.openwrt`（thin LTO）aarch64 静态构建约 47 MiB，需在目标路由器确认剩余存储与 RAM 空间 | 未验 |

---

## 10. 已知未验项汇总（上生产前必过）

1. **OpenWrt 真机矩阵（GL-MT3000 / MT7981 / 512MB RAM）**：
   - 静态 `aarch64-unknown-linux-musl` 真机运行、内存峰值与 Flash 空间占用。
   - `pidof clash`、`ubus call service list '{"name":"openclash"}'`、procd `SIGTERM` 停止与 `SIGHUP` 重载。
   - Redir TCP、TProxy TCP/UDP、TUN IPv4/IPv6（`utun` / fwmark `0x162` / table `0x162`）、路由器本机代理、Fake-IP / Redir-Host DNS、DNSmasq 接管与异常清理、`netifd` `/tmp/resolv.conf.d/` 实测。
2. **控制面板与 LuCI 联调**：
   - metacubexd、zashboard、yacd 及 OpenClash LuCI 对 `/version`、`/group`、`/configs` (GET/PATCH/PUT)、`/rules?offset=&limit=`、UUID 连接 ID、`/cache/*/flush`、`/restart`、`/ui` 与 `403` `/upgrade` 的实际交互表现。
3. **Tailscale (`tsnet`)**：
   - 静态 musl 构建（本地脚本与 CI）均未引入 Go/cgo 工具链，`libconcord_tsnet.so` 未编入（`dlopen` 按需加载设计）；若需在 OpenWrt 上启用 `mesh.tailscale`，需另行构建对应 musl 共享库并实机验证。
4. **受限沙箱环境中的 UDP 回环测试**：
   - 开发沙箱禁用 UDP bind（`Operation not permitted`），`concord-dns` 的回环 UDP exchange 测试与部分 `concord-inbound`/`concord-platform` UDP 单元测试需在允许 UDP 的 Linux 主机或真机复跑。
