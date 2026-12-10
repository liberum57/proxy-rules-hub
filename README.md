# proxy-rules-hub

从一份 `custom.yaml` 生成 7 个生态的 9 份文件。每种客户端使用一套日常分流配置。

- **Clash Verge Rev / Mihomo Party / FlClash**（`dist/clash-verge/Script.js`）
- **OpenClash (Meta) / Clash Meta for Android (CMFA) / 任意 Go Mihomo 内核**（`dist/mihomo/override.yaml`，不含闭源 Stash）
- **v2rayN（PC Xray & sing-box 双内核） / v2rayNG（Android Xray 单内核）**（`dist/v2rayn/routing.json` + `dns-xray.json` + `dns-singbox.json`）
- **sing-box 1.12+/1.14+ 原生客户端（iOS SFI / Android SFA / GUI.for.SingBox / 软路由）**（`dist/sing-box/route.json`）
- **Shadowrocket（小火箭 iOS）**（`dist/shadowrocket/rules.conf`）
- **Surge（iOS / macOS）**（`dist/surge/rules-snippet.conf`）
- **Loon（iOS）**（`dist/loon/rules-snippet.conf`）

## 保护范围

- 日常分流允许国内域名、国内 IP 和私网直连。Mihomo 仅对私网及认证探测域名保留系统 DNS 例外。代理节点域名默认通过直连的纯 IP DoH 解析，解析方可见节点域名。
- Mihomo 的域名代理规则和末尾匹配均带拒绝兜底，避免不支持 UDP 的节点跳过代理后落入直连。TCP/UDP 853 优先拒绝，依赖强制私人 DNS 的程序可能断网。443 上的 DoH 无法用端口区分。规则仅覆盖进入内核的连接，无法保护客户端退出后的流量或保证节点实际出口地区。
- 订阅下载、规则更新和系统自带服务需按客户端检查。使用 AI 桌面端时另见 [Windows Guard](tools/windows-ai-tun-guard/README.md)。
- **自定义规则优先级最高**：`custom.yaml`（`reject > proxy > direct`）位于 `@cn` 之前，已默认修复 `category-games@cn` 误伤 Steam 创意工坊（`steamusercontent.com`）、`apple@cn` 误伤 Apple Intelligence（`guzzoni.apple.com`、`configuration.ls.apple.com`），并预补未进上游的国内视频/PCDN 域（`nexusedgeio.com`、`bytevcloudapi.com`、`bytevcloudvod.com`、`byteicdn.com`）。
- **每日自动进化 + 换节点一劳永逸**：底层统一通过官方 `cdn.jsdelivr.net` 对接全量活跃日更上游（`MetaCubeX/meta-rules-dat` + `Loyalsoldier/surge-rules` + `Repcz/Tool`，已剔除已归档停更的 `blackmatrix7/ios_rule_script`）；每周一自动巡检全部上游链接的 HTTP 200、严格规则白名单与 GitHub 仓库存活性（自动拦截 `archived` / 长期停更），异常自动开 GitHub Issue 告警并在恢复后自关闭。

> **⚠️ 安全约定**：本仓库保持 **Private（私有）**，**切勿写入任何节点密码、UUID 或机场订阅链接**。

---

## 目录结构

```text
proxy-rules-hub/
├── custom.yaml                         # 唯一需要日常编辑的文件（自定义直连/代理/屏蔽域名）
├── scripts/build.py                    # 零依赖构建脚本（内置域名清洗、CDN 单源常量 `JSDELIVR_HOST`）
├── tests/test_rules.py                 # 离线 P0 防泄露、CN2 正则、IPv6 顺序回归测试（零依赖）
├── .github/workflows/build.yml         # CI 自动构建 + 全端 P0 门禁 + 每周全量上游巡检与原生 Issue 告警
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
1. 复制 `dist/clash-verge/Script.js` 粘贴到 **全局扩展脚本（Global Extend Script）** 保存。
2. 在 FlClash 的 Scripts（脚本）里绑定 `Script.js`。保持 Rule（规则）模式、TUN（虚拟网卡）、Strict Route（严格路由）和 IPv6 开启，关闭客户端额外 DNS 覆写。Global（全局）模式会跳过 AI 隔离和端口规则。
3. 刷新订阅后在 Proxies（代理）中分别选择普通和 AI 专用出口。AI 组只使用名称筛选后的节点，空组拒绝。节点标签不能证明出口地区，请自行核验。只有远程提供者时，脚本无法预知其可用性，内核空组拒绝，日常直连仍保留。脚本能识别的空订阅仅保留私网 IP 直连。
4. 订阅自带的 DNS、ECS、hosts、额外监听器和路由排除不再继承。依赖私有解析的节点需单独在可信本地配置中指定准确的节点地址，避免通配映射。检查 Runtime Config（运行配置）是否仍被客户端二次覆写，确认 TUN、DNS 劫持、路由排除与最后两条规则。
5. 修改后运行 `python -W error scripts/build.py` 和 `python -m unittest discover -s tests -v`。测试自动检测 Node、Windows PowerShell、Mihomo 和本地 Geo 数据。可通过 `MIHOMO_BIN`、`MIHOMO_DATA` 指定内核和数据目录。真实内核测试只使用临时目录、模拟配置和回环地址。

### 2. OpenClash (Meta) / CMFA 静态覆写

1. 用 `dist/mihomo/override.yaml` 替换整个 DNS 与规则段，并合并新增的 `AI 专用` 组。主配置必须保留 `PROXY`，设为 `empty-fallback: REJECT` 且移除直连选项。避免重复同名组。静态模板无法清洗主配置中的节点、hosts、监听器和 TUN 排除项，请手工检查。
2. 在客户端开启 TUN（虚拟网卡）、Strict Route（严格路由）、IPv6 和 TCP/UDP 53 劫持。静态覆写不接管 TUN。使用支持 `include-all`、`exclude-type` 和 `empty-fallback` 的内核。

### 3. v2rayN（PC 双内核）与 v2rayNG（Android Xray 单内核）
- **PC 端 v2rayN**：
  1. **Geo 与自动更新**：在设置中将 `geosite.dat` / `geoip.dat` 与 sing-box 规则集源指向 **`MetaCubeX/meta-rules-dat`**，**开启自动更新 Geo 文件**并手动更新一次。
  2. **导入路由**：复制 `dist/v2rayn/routing.json` → **设置 → 路由设置** → 新建规则集 → **从剪贴板导入规则** → 设为活动路由（域名策略保持 `IPIfNonMatch`，已移除会废掉 `geoip:cn` 的 `0-65535` 规则）。
  3. **导入 DNS（必做）**：打开 **设置 → DNS 设置**，把 `dist/v2rayn/dns-xray.json` 贴进 Xray DNS、把 `dist/v2rayn/dns-singbox.json` 贴进 sing-box DNS（`dns-singbox.json` 已严格按 v2rayN `Rule4Sbox` 强类型使用数值 `query_type: [65, 64]` 与数组 `rule_set`）。
     - **⚠️ TUN 模式必看**：v2rayN 区分 **普通 DNS（NormalDNS）** 与 **TUN DNS（TunDNS）** 两个输入框；若开启 TUN 模式，请务必在 **TUN DNS** 栏也同步粘贴对应 JSON，否则会回退到内置默认 DNS。
     - **⚠️ 代理节点域名引导提示**：v2rayN 会把当前节点域名追加到自定义 Xray DNS 列表末尾，若你的代理节点自身使用了会命中 `geosite:geolocation-!cn` 或 `geosite:gfw` 的域名（不仅是 `*.workers.dev`，也包括 `*.cloudflare.com`、`*.amazonaws.com`、`*.duckdns.org`、`*.azure.com` 等），会被前段 `finalQuery: true` 截断引发引导死锁，请在 v2rayN 的 `hosts` 中预填节点 IP。
- **Android 端 v2rayNG**（仅支持 Xray 单内核，无自定义 JSON DNS 贴入框）：
  1. 在 v2rayNG **设置 → 自定义规则 / 资产文件** 中更新为 `MetaCubeX/meta-rules-dat` 的 `geosite.dat` / `geoip.dat`，剪贴板导入 `dist/v2rayn/routing.json`。
  2. 在 v2rayNG 设置中将 **远程 DNS** 设为 `https://1.1.1.1/dns-query`、**国内 DNS** 设为 `https+local://223.5.5.5/dns-query`。

### 4. sing-box 1.12+/1.14+ 原生客户端（iOS SFI / Android SFA / GUI.for.SingBox / 软路由）
- `dist/sing-box/route.json` 已完整包含 **0 泄露 `"dns"` + `"route"`**（无 `detour: "direct"` 崩溃、无废弃 `download_detour` / `independent_cache` 字段、数值 `[65, 64]` 屏蔽 HTTPS/SVCB、精准 `protocol: "quic"` 拦截不伤 DTLS SSL-VPN）。
- 直接合入你的主配置并确保 `outbounds` 含 `"proxy"` 和 `"direct"` 即可（若你的代理节点自身使用被墙/污染域名，建议在节点或 hosts 预填其 IP）。
- **版本与出站提示**：请将 `"proxy"` 放在主配置 `outbounds` **首位**以确保远程 `.srs` 默认经代理拉取；若使用 **sing-box 1.14+**，可在主配置增加顶层 `http_clients` 并在 `route` 中设置 `default_http_client`（1.14 已废弃隐式默认客户端，计划 1.16 移除）。另 sing-box DNS 当前采用单主 DoH（`1.1.1.1` / `223.5.5.5`）无多上游竞速。

### 5. Shadowrocket（小火箭 iOS）
- 在 Config（配置）导入 `dist/shadowrocket/rules.conf` 并点 Use Config（使用配置）。首页将 Global Routing（全局路由）设为 Config（配置），手选可信的 AI 出口。iOS 版没有自动按名称筛选节点的脚本。
- 网站主备 DoH 均带 `#proxy`。不要另加系统 DNS 覆写。开启 On Demand（按需连接），在 Wi-Fi 和蜂窝网络间切换后核对重连、DNS 和 IPv6。按需重连无法保证 VPN 断开时阻止所有连接，旧版 `bypass-system` 参数在新版本上可能不生效。

### 6. Surge（iOS / macOS）与 Loon（iOS）
- **Surge**：将 `dist/surge/rules-snippet.conf` 替换进配置的 `[Rule]` 区（已含海外 IPv6/QUIC 兜底与 `FINAL,PROXY,dns-failed`；请同时在 Surge 5 `[General]` 开启 `block-quic = all-proxy`、`ipv6 = true`、`dns-server = 223.5.5.5, 119.29.29.29` 与 **`encrypted-dns-server = https://223.5.5.5/dns-query, https://1.12.12.12/dns-query`**）。
- **Loon**：将 `dist/loon/rules-snippet.conf` 分别粘贴进配置的 `[Rule]` 与 `[Remote Rule]` 区（完全符合 Loon 原生语法，无 `DOMAIN-SET`），并按文件顶部注释在 Loon `[General]` 中同步配置纯 IP DoH、`ipv6 = true` 与 `disable-stun = true`；如需屏蔽 QUIC，请在 `[Proxy]` / `[Remote Proxy]` 节点或订阅参数中添加 `block-quic=true`。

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
