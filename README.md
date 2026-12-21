# proxy-rules-hub

从一份 `custom.yaml` 生成 7 个生态的 9 份文件。每种客户端使用一套日常分流配置。

- **Clash Verge Rev / Mihomo Party / FlClash**（`dist/clash-verge/Script.js`）
- **OpenClash (Meta) / Clash Meta for Android (CMFA) / 任意 Go Mihomo 内核**（`dist/mihomo/override.yaml`，不含闭源 Stash）
- **v2rayN（PC Xray & sing-box 双内核） / v2rayNG（Android Xray 单内核）**（`dist/v2rayn/routing.json` + `dns-xray.json` + `dns-singbox.json`）
- **sing-box 1.12+/1.14+ 原生客户端（iOS SFI / Android SFA / GUI.for.SingBox / 软路由）**（`dist/sing-box/route.json`）
- **Shadowrocket（小火箭 iOS）**（`dist/shadowrocket/rules.conf`）
- **Surge（iOS / macOS）**（`dist/surge/rules-snippet.conf`）
- **Loon（iOS）**（`dist/loon/rules-snippet.conf`）

## 三台主力设备如何持续更新

| 设备 | 首次导入与日常刷新 |
| --- | --- |
| Windows · Clash Verge Rev | 将 `dist/clash-verge/Script.js` 保存为 Global Extend Script（全局扩展脚本）。使用 Rule（规则）和 TUN（虚拟网卡）。脚本设置 Mihomo 每 24 小时检查公开 Geo 数据。重新应用个人脚本后，在仓库根目录运行 `powershell.exe -NoProfile -File .\tools\Test-VergeScriptSync.ps1`，完整检查需要 Node.js。 |
| Android · FlClash | 在 Scripts（脚本）导入同一份 JS，绑定正在使用的订阅。v0.9.5 的 Resources（资源）会覆盖脚本中的 Geo 设置，在这里开启 Auto Update（自动更新），间隔选 24 小时，GeoIP / GeoSite 选 MetaCubeX。保留规则模式和 VPN，关闭 Append System DNS（追加系统 DNS）。在 TUN 的 DNS Hijacking（DNS 劫持）覆写中同时设置 `any:53`、`tcp://any:53`。Android 需要断线期间也阻断直连时，使用系统 Always-on VPN（始终开启 VPN）和 Block connections without VPN（阻止未使用 VPN 的连接），再测试国内 App 与联网认证。 |
| iPhone · Shadowrocket | 导入 `dist/shadowrocket/rules.conf` 后选 Use Config（使用配置），全局路由选 Config（配置）。在 Settings（设置）的配置更新中启用 Auto Background Update（自动后台更新），间隔选 1 天，并启用 GeoLite2 数据库更新和 iOS Background App Refresh（后台 App 刷新）。本地配置引用的公开规则集可刷新。首次使用时重新编译配置，检查规则集下载状态，再测试 Wi-Fi 与蜂窝切换。iOS 决定实际后台运行时间。 |

个人规则保存在私有仓库。GitHub 在源码变更后构建产物，计划于每天新加坡时间 10:17 检查公开上游和真实内核的代表性分流。异常进入私有仓库的 Issue。客户端各自从上游拉取公开数据。以后修改 `custom.yaml` 或生成器时，比对文件头的 `rules-version`，重新导入变动的个人文件。已保存的本地脚本和配置由设备持有。

规则仅对已进入 TUN / VPN 的流量生效。首次设置后分别打开一个国内视频、一个海外网站和一个 AI 服务，检查连接日志及浏览器看到的 IP、DNS、WebRTC 出口。FlClash 的最终配置还取决于 App 的覆写和分应用 VPN 范围。[FlClash 的配置合并](https://github.com/concord-net/FlClash/blob/v0.9.5/lib/common/task.dart) · [Shadowrocket 更新与规则说明](https://github.com/lowertop/Shadowrocket)

## 自动检查与客户端差异

每日任务会用 Mihomo 真实内核和公开 Geo 数据测试 65 个常用域名的路由与 DNS 策略，核对苹果端公开域名表，并重放 Shadowrocket、Surge、Loon 的纯域名规则顺序。检查 10 份上游文本表的条目数，变化超过基线的 35% 且相差超过 10 条时告警。确认合理后更新 `scripts/audit.py`。巡检不阻止客户端自行刷新。用固定版本和 SHA-256 校验的 sing-box、Xray 验证合成配置。Mihomo 使用两个回环代理模拟主节点故障和恢复，并验证 DNS 失败时的策略。Windows Guard 的模拟测试在推送和手动运行时执行。移动端系统权限、网络切换和应用自己的 DNS 需要真机核实。

- 7 个生态都将核心海外服务指向统一代理。各端均显式拒绝 853，DNS 劫持、53 端口处理与 IPv6 取决于客户端。v2rayN/v2rayNG 共用路由不直接封禁全部 IPv6，Xray 使用 IPv4 DNS。Surge 与 Loon 产物仅包含规则段，需核对主配置中的解析器与代理组。
- Verge 更新个人脚本后，点击 Profiles（订阅）中的 Reactivate Profile（重新激活订阅），无需更新节点。运行 `tools/Test-VergeScriptSync.ps1` 核对分组、Geo 自动更新、TUN、DNS 和路由。固定出口时直接选节点。私有脚本不通过公开链接下发。

## 保护范围

- 三端优先按已识别的域名分流，域名规则之后再判断目标 IP。海外登录和源码下载的少量例外集中在 `custom.yaml`。普通未知 HTTPS 域名在没有已知目标 IP 时默认代理；国内公网裸 IP 保留直连，供使用 HTTPDNS 或直接连接 CDN 的国内 App 使用。有国内目标 IP、却无匹配域名规则的流量也可能直连。每日回归用微信、支付宝、京东、淘宝、视频 CDN、高德以及海外登录和 API 等代表域名核对策略，Mihomo 同时核对 DNS 上游。
- 日常分流允许国内域名、国内 IP 和私网直连。Mihomo 仅对私网及认证探测域名保留系统 DNS 例外。代理节点域名默认通过直连的纯 IP DoH 解析，解析方可见节点域名。
- 主力 Mihomo 配置需要支持 `fake-ip-filter-mode: rule` 的内核。显式屏蔽域名得到空 DNS 应答；显式代理的子域名即使位于直连父域名之下，也保留 Fake-IP 映射，让后续连接按域名分流。本地节点同名时保留第一个名称，后续节点使用空闲编号。更换同名节点的订阅顺序后，复核 PROXY 所选出口。
- Mihomo 的代理规则带拒绝兜底。三端优先拒绝进入普通分流的 TCP/UDP 853 和 53，已被 TUN 接管的 53 查询交给内部 DNS。应用强制使用外部专用解析器时可能报错。443 上的 DoH 随 HTTPS 连接分流。
- 订阅下载、规则更新和系统自带服务需按客户端检查。使用 AI 桌面端时另见 [Windows Guard](tools/windows-ai-tun-guard/README.md)。
- **自定义规则优先级最高**：`custom.yaml`（`reject > proxy > direct`）位于 `@cn` 之前，已默认修复 `category-games@cn` 误伤 Steam 创意工坊（`steamusercontent.com`）、`apple@cn` 误伤 Apple Intelligence（`guzzoni.apple.com`、`configuration.ls.apple.com`），并预补未进上游的国内视频/PCDN 域（`nexusedgeio.com`、`bytevcloudapi.com`、`bytevcloudvod.com`、`byteicdn.com`）。
- 公开规则源使用 MetaCubeX、Loyalsoldier 和 Repcz，由 jsDelivr 分发。每日巡检查格式、代表性域名和上游仓库状态。二进制文件的 HEAD 请求受限时，用同一地址的分段 GET 和普通 GET 复核，每次最多读取 256 字节。持续故障保留失败状态，相同告警不重复评论。

> **⚠️ 安全约定**：本仓库保持 **Private（私有）**，**切勿写入任何节点密码、UUID 或机场订阅链接**。

---

## 目录结构

```text
proxy-rules-hub/
├── custom.yaml                         # 唯一需要日常编辑的文件（自定义直连/代理/屏蔽域名）
├── scripts/build.py                    # 零依赖构建脚本（内置域名清洗、CDN 单源常量 `JSDELIVR_HOST`）
├── tests/test_rules.py                 # 离线 P0 防泄露、策略组、IPv6 顺序回归测试（零依赖）
├── .github/workflows/build.yml         # CI 自动构建、每日上游巡检与私有 Issue 告警
├── tools/windows-ai-tun-guard/         # （可选）Windows 4 大 AI 桌面软件单程序 TUN 防直连防火墙工具
└── dist/
    ├── clash-verge/Script.js           # Clash Verge Rev / Mihomo Party / FlClash 全局脚本
    ├── mihomo/override.yaml            # OpenClash (Meta) / CMFA / Mihomo 纯 YAML 覆写
    ├── v2rayn/
    │   ├── routing.json                # v2rayN / v2rayNG 剪贴板一键导入路由（无 port 0-65535 陷阱）
    │   ├── dns-xray.json               # v2rayN Xray 分流 DNS（国内 223.5.5.5 + 1.12.12.12 / 海外 1.1.1.1 + 8.8.8.8 全双活）
    │   └── dns-singbox.json            # v2rayN sing-box 1.12+ 分流 DNS
    ├── sing-box/route.json             # sing-box 1.12+/1.14+ 完整 dns + route + .srs
    ├── shadowrocket/rules.conf         # Shadowrocket（小火箭 iOS）完整配置
    ├── surge/rules-snippet.conf        # Surge 专用 [Rule] 规则段
    └── loon/rules-snippet.conf         # Loon 专用 [Rule] + [Remote Rule] 规则段
```

---

## 各端首次配置指南（按客户端选择）

### 1. Clash Verge Rev / Mihomo Party / FlClash

Windows 的 TUN 开关由 Clash Verge 管理，Android 的 VPN 连接由 FlClash 和系统管理。未接管开关的脚本宿主默认请求启用 TUN，仍需内核支持和系统权限。独立的 YAML 覆写模板只负责规则与 DNS，TUN 由主配置管理。Shadowrocket 使用自己的 VPN 和 CONF 配置。

Verge 2.6 会对脚本的映射重新排序。脚本在 Verge 宿主内用 Mihomo 支持的大小写前缀固定 GeoSite 的 DNS 优先级。保留脚本中的大小写，其他客户端沿用原来的策略格式。升级 Verge 后运行同步检查，确认界面开关和 DNS 顺序仍按预期生效。

1. 复制 `dist/clash-verge/Script.js` 粘贴到 **全局扩展脚本（Global Extend Script）** 保存。
2. 在 FlClash 的 Scripts（脚本）里绑定 `Script.js`。两端使用 Rule（规则）模式，开启 TUN（虚拟网卡）和 IPv6，关闭额外 DNS 上游覆写。Windows 开启 Strict Route（严格路由）。Android 的系统 VPN 和 DNS 劫持设置见上表。Global（全局）模式会跳过域名、IP 和端口规则。
3. 在 Proxies（代理）中给 `PROXY` 选择“故障转移”。海外网站、AI 与登录共用一个出口。多节点或有提供者时，首选“故障转移”，按订阅顺序选可用节点，每 120 秒按需检查。另有“最低延迟”每 300 秒按需测速，容差 50 毫秒。两组都用 HTTPS 204 测试，可手选固定节点。客户端可能记住旧选择。备选节点也应可信，切换会影响新连接，正在进行的会话可能需要重连。空组拒绝，脚本能识别的空订阅仅放行私网 IP。内核的 GLOBAL 用于全局模式。
4. 订阅自带的 DNS、ECS、hosts、额外监听器和路由排除不再继承。依赖私有解析的节点需单独在可信本地配置中指定准确的节点地址，避免通配映射。检查 Runtime Config（运行配置）是否仍被客户端二次覆写，确认 TUN、DNS 劫持、路由排除与最后两条规则。
5. 修改后运行 `python -W error scripts/build.py` 和 `python -m unittest discover -s tests -v`。测试自动检测 Node、Windows PowerShell、Mihomo 和本地 Geo 数据。可通过 `MIHOMO_BIN`、`MIHOMO_DATA` 指定内核和数据目录。真实内核测试只使用临时目录、模拟配置和回环地址。

### 2. OpenClash (Meta) / CMFA 静态覆写

1. 用 `dist/mihomo/override.yaml` 替换整个 DNS 与规则段，移除旧模板增加的 `AI 专用` 组。主配置必须保留 `PROXY`，设为 `empty-fallback: REJECT` 且移除直连选项。避免重复同名组。静态模板无法清洗主配置中的节点、hosts、监听器和 TUN 排除项，请手工检查。
2. 在客户端开启 TUN（虚拟网卡）、Strict Route（严格路由）、IPv6 和 TCP/UDP 53 劫持。静态覆写不接管 TUN。使用支持 `empty-fallback` 和规则式 Fake-IP 的内核。

### 3. v2rayN（PC 双内核）与 v2rayNG（Android Xray 单内核）
- **PC 端 v2rayN**：
  1. **Geo 与自动更新**：在设置中将 `geosite.dat` / `geoip.dat` 与 sing-box 规则集源指向 **`MetaCubeX/meta-rules-dat`**，**开启自动更新 Geo 文件**并手动更新一次。
  2. **导入路由**：复制 `dist/v2rayn/routing.json` → **设置 → 路由设置** → 新建规则集 → **从剪贴板导入规则** → 设为活动路由（Xray 的 Domain Strategy（域名策略）选 `AsIs`，避免未知域名为了 IP 分流触发解析。保留首个出站为代理，国内裸 IP 仍参与 GeoIP 匹配）。
  3. **导入 DNS（必做）**：打开 **设置 → DNS 设置**，把 `dist/v2rayn/dns-xray.json` 贴进 Xray DNS、把 `dist/v2rayn/dns-singbox.json` 贴进 sing-box DNS（`dns-singbox.json` 已严格按 v2rayN `Rule4Sbox` 强类型使用数值 `query_type: [65, 64]` 与数组 `rule_set`）。
     - **⚠️ TUN 模式必看**：v2rayN 区分 **普通 DNS（NormalDNS）** 与 **TUN DNS（TunDNS）** 两个输入框；若开启 TUN 模式，请务必在 **TUN DNS** 栏也同步粘贴对应 JSON，否则会回退到内置默认 DNS。
     - **⚠️ 代理节点域名引导提示**：v2rayN 会把当前节点域名追加到自定义 Xray DNS 列表末尾，若你的代理节点自身使用了会命中 `geosite:geolocation-!cn` 或 `geosite:gfw` 的域名（不仅是 `*.workers.dev`，也包括 `*.cloudflare.com`、`*.amazonaws.com`、`*.duckdns.org`、`*.azure.com` 等），会被前段 `finalQuery: true` 截断引发引导死锁，请在 v2rayN 的 `hosts` 中预填节点 IP。
- **Android 端 v2rayNG**（仅支持 Xray 单内核，无自定义 JSON DNS 贴入框）：
  1. 在 v2rayNG **设置 → 自定义规则 / 资产文件** 中更新为 `MetaCubeX/meta-rules-dat` 的 `geosite.dat` / `geoip.dat`，剪贴板导入 `dist/v2rayn/routing.json`。
  2. 在 v2rayNG 设置中将 **远程 DNS** 设为 `https://1.1.1.1/dns-query`、**国内 DNS** 设为 `https+local://223.5.5.5/dns-query`。

### 4. sing-box 1.12+/1.14+ 原生客户端（iOS SFI / Android SFA / GUI.for.SingBox / 软路由）
- `dist/sing-box/route.json` 包含 `dns` 和 `route`。未知域名默认转代理，不为匹配国内地址主动 resolve。配置细节（无 `detour: "direct"` 崩溃、无废弃 `download_detour` / `independent_cache` 字段、数值 `[65, 64]` 屏蔽 HTTPS/SVCB、精准 `protocol: "quic"` 拦截不伤 DTLS SSL-VPN）。
- 直接合入你的主配置并确保 `outbounds` 含 `"proxy"` 和 `"direct"` 即可（若你的代理节点自身使用被墙/污染域名，建议在节点或 hosts 预填其 IP）。
- **版本与出站提示**：请将 `"proxy"` 放在主配置 `outbounds` **首位**以确保远程 `.srs` 默认经代理拉取；若使用 **sing-box 1.14+**，可在主配置增加顶层 `http_clients` 并在 `route` 中设置 `default_http_client`（1.14 已废弃隐式默认客户端，计划 1.16 移除）。另 sing-box DNS 当前采用单主 DoH（`1.1.1.1` / `223.5.5.5`）无多上游竞速。

### 5. Shadowrocket（小火箭 iOS）
- 在 Config（配置）导入 `dist/shadowrocket/rules.conf` 并点 Use Config（使用配置）。首页将 Global Routing（全局路由）设为 Config（配置），手选可信的海外出口。
- 网站主备 DoH 均带 `#proxy`。不要另加系统 DNS 覆写。开启 On Demand（按需连接），在 Wi-Fi 和蜂窝网络间切换后核对重连、DNS 和 IPv6。按需重连无法保证 VPN 断开时阻止所有连接，旧版 `bypass-system` 参数在新版本上可能不生效。

### 6. Surge（iOS / macOS）与 Loon（iOS）
- **Surge**：将 `dist/surge/rules-snippet.conf` 替换进配置的 `[Rule]` 区（已含海外 IPv6/QUIC 兜底与 `FINAL,PROXY,dns-failed`；请同时在 Surge 5 `[General]` 开启 `block-quic = all-proxy`、`ipv6 = true`、`dns-server = 223.5.5.5, 119.29.29.29` 与 **`encrypted-dns-server = https://223.5.5.5/dns-query, https://1.12.12.12/dns-query`**）。
- **Loon**：将 `dist/loon/rules-snippet.conf` 分别粘贴进配置的 `[Rule]` 与 `[Remote Rule]` 区（完全符合 Loon 原生语法，无 `DOMAIN-SET`），并按文件顶部注释在 Loon 3.1.7+ `[General]` 中同步配置 `hijack-dns = *:53`、纯 IP DoH、`ipv6 = true` 与 `disable-stun = true`；如需屏蔽 QUIC，请在 `[Proxy]` / `[Remote Proxy]` 节点或订阅参数中添加 `block-quic=true`。

> 内容更新时比对 `rules-version`，重新应用 Verge 全局脚本、FlClash 已绑定脚本和 Shadowrocket 已选用配置。Windows 可从仓库根目录运行 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Test-VergeScriptSync.ps1`。它比较仓库与本机全局脚本、运行 YAML 和生产内核的规则，并检查 TUN、严格路由和 DNS 劫持。Verge 未启动时可加 `-FilesOnly` 只比较全局脚本。节点订阅和 Geo 数据的自动更新各自独立。

---

## 长期运维排障速查（未来几年需要维护时看这里）

| 场景 / 告警现象 | 处理方式 | 需要改的文件 |
| --- | --- | --- |
| 某国内 App（如短剧/视频 PCDN）个别资源误走代理 | 看客户端日志找到漏网域名，加进 `direct_domains`，推送后 CI 自动同步全部 7 端 | 仅 `custom.yaml` |
| 某海外/AI 新服务误走直连 | 加进 `proxy_domains`，推送后 CI 自动同步全部 7 端 | 仅 `custom.yaml` |
| 收到 `[Alert] Proxy Rules Upstream Check Failed`（某 CDN 抖动或上游改路径） | 换 CDN 镜像只改第 1 处 `JSDELIVR_HOST`；换单条规则链接改 `APPLE_RULES_URLS` / `SINGBOX_SRS_URLS` / `GEOX_URLS` | 仅 `scripts/build.py` 顶部常量 |
| 本地修改后自检 | `python scripts/build.py && python -m unittest discover -s tests -v` | 零外部依赖 |
| Python / Actions 大版本到期（2030 年后） | 升级 `python-version` 与 `actions/*@v*` | `.github/workflows/build.yml` |
