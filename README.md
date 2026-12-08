# proxy-rules-hub（个人私有 · 全球主流代理软件 0 泄露一劳永逸规则库）

**1 份数据源（`custom.yaml`）→ 7 大生态、9 份红队级 0 泄露产物**，覆盖主流代理软件与内核：
- **Clash Verge Rev / Mihomo Party / FlClash**（`dist/clash-verge/Script.js`）
- **OpenClash (Meta) / Clash Meta for Android (CMFA) / 任意 Go Mihomo 内核**（`dist/mihomo/override.yaml`，不含闭源 Stash）
- **v2rayN（PC Xray & sing-box 双内核） / v2rayNG（Android Xray 单内核）**（`dist/v2rayn/routing.json` + `dns-xray.json` + `dns-singbox.json`）
- **sing-box 1.12+/1.14+ 原生客户端（iOS SFI / Android SFA / GUI.for.SingBox / 软路由）**（`dist/sing-box/route.json`）
- **Shadowrocket（小火箭 iOS）**（`dist/shadowrocket/rules.conf`）
- **Surge（iOS / macOS）**（`dist/surge/rules-snippet.conf`）
- **Loon（iOS）**（`dist/loon/rules-snippet.conf`）

核心设计原则：
- **全端红队级 0 DNS / 0 IPv6 泄露**：
  - 全端 100% 纯 IP 加密 DoH（`223.5.5.5` / `1.12.12.12` / `1.1.1.1` / `8.8.8.8`，零域名引导解析）；
  - 仅纯局域网（`geosite:private`）与 Captive Wi-Fi 认证门户走本地 DHCP，保障 NAS / Tailscale MagicDNS / 酒店 Wi-Fi 认证不瘫痪，且绝不触碰任何海外域名；
  - TUN 内部接管 IPv6：在 `GEOIP,CN` 之后精准阻断剩余海外公网 `::/0` IPv6（放行局域网 `fe80::/10`、`fc00::/7` 与国内视频 PCDN / HTTPDNS 的国内 IPv6 直连），既彻底防海外双栈/5G 旁路泄露，又不误杀红果短剧/抖音/B站等国内视频 IPv6；
  - Shadowrocket 启用 `hijack-dns = *:53`、`#proxy` 回退 DoH，全部 IP/GEOIP 规则显式内联 `,no-resolve`。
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
    │   ├── dns-xray.json               # v2rayN Xray 0 泄露分流 DNS（国内 223.5.5.5 + 1.12.12.12 / 海外 1.1.1.1 + 8.8.8.8 全双活）
    │   └── dns-singbox.json            # v2rayN sing-box 1.12+ 0 泄露分流 DNS
    ├── sing-box/route.json             # sing-box 1.12+/1.14+ 完整 0 泄露 dns + route + .srs
    ├── shadowrocket/rules.conf         # Shadowrocket（小火箭 iOS）0 泄露完整配置
    ├── surge/rules-snippet.conf        # Surge 专用 [Rule] 规则段
    └── loon/rules-snippet.conf         # Loon 专用 [Rule] + [Remote Rule] 规则段
```

---

## 各端首次配置指南（每端只配 1 次，之后换节点永不动规则）

### 1. Clash Verge Rev / Mihomo Party / FlClash
1. 复制 `dist/clash-verge/Script.js` 粘贴到 **全局扩展脚本（Global Extend Script）** 保存。
2. 重新切换或刷新一次当前订阅即生效；自动兼容单节点、多节点、机场私有 `proxy-server-nameserver-policy`（安全保留 `system` / `dhcp://` / `ip:port` / IPv6 与 `direct-nameserver-follow-policy`，并将代理节点 DNS 强制归位 `#DIRECT`）及纯 `proxy-providers` 订阅（不硬编码 macOS 不兼容的 TUN `device` 与 `mtu`；非接管客户端下 TUN 自动放行 Tailscale `100.64.0.0/10` + `fd7a:115c:a1e0::/48` 并合并原排除项，Clash Verge Rev 2.5+ 应用设置接管模式下自动保留 `dns-mode` 并将 `route-exclude-address` 交回 GUI 避免丢弃警告；全策略组强制 `empty-fallback: REJECT` 且移除 `DIRECT` 并显式定义 `PROXY` 置顶的 `GLOBAL` 组，彻底防止节点空载或切到全局模式时回落直连泄露；自动过滤假节点且不误杀 `大流量`/`0.5x流量`、过滤含小写 `hk-01`/`cn-01` 及 `PVG`/`PKX` 在内的 AI 封锁区且不误杀 `CN2`、`SHA256` 与加拿大 `CAN` 节点）。

### 2. OpenClash (Meta) / Clash Meta for Android (CMFA)（纯 YAML，不含 Stash）
1. 使用 `dist/mihomo/override.yaml` 覆盖 `geodata-mode`、`geox-url`、`sniffer`、`dns`、`rules` 段。
2. 确保主代理策略组名严格为大写 `PROXY`；若特殊机场含自定义 `proxy-server-nameserver-policy`，请合并保留。
3. **IPv6 闭环提醒**：`override.yaml` 不接管 `tun:` 段，请在 OpenClash / CMFA 面板中启用 **Fake-IP + IPv6 TUN 接管**，否则 `IP-CIDR6,::/0,REJECT` 无法拦截双栈旁路 IPv6。

### 3. v2rayN（PC 双内核）与 v2rayNG（Android Xray 单内核）
- **PC 端 v2rayN**：
  1. **Geo 与自动更新**：在设置中将 `geosite.dat` / `geoip.dat` 与 sing-box 规则集源指向 **`MetaCubeX/meta-rules-dat`**，**开启自动更新 Geo 文件**并手动更新一次。
  2. **导入路由**：复制 `dist/v2rayn/routing.json` → **设置 → 路由设置** → 新建规则集 → **从剪贴板导入规则** → 设为活动路由（域名策略保持 `IPIfNonMatch`，已移除会废掉 `geoip:cn` 的 `0-65535` 规则）。
  3. **导入 0 泄露 DNS（必做）**：打开 **设置 → DNS 设置**，把 `dist/v2rayn/dns-xray.json` 贴进 Xray DNS、把 `dist/v2rayn/dns-singbox.json` 贴进 sing-box DNS（`dns-singbox.json` 已严格按 v2rayN `Rule4Sbox` 强类型使用数值 `query_type: [65, 64]` 与数组 `rule_set`）。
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
- 将 `dist/shadowrocket/rules.conf` 发到 iPhone → 共享到 **Shadowrocket** → 底部「配置」点 `rules.conf` → **使用配置**，首页确认 **全局路由 = 配置**。
- 确认小火箭「设置 → DNS」未手动覆写国内运营商 DNS，且 iOS 关闭「iCloud 私密中继」。
- *提示*：因启用 `dns-direct-system = false` 彻底防泄露，少数依赖本地路由器 DHCP 的酒店 Captive 门户或内网 `*.lan` 域名若解析失败，可临时暂停小火箭完成认证或在 `[Host]` 写静态 IP。

### 6. Surge（iOS / macOS）与 Loon（iOS）
- **Surge**：将 `dist/surge/rules-snippet.conf` 替换进配置的 `[Rule]` 区（已含海外 IPv6/QUIC 兜底与 `FINAL,PROXY,dns-failed`；请同时在 Surge 5 `[General]` 开启 `block-quic = all-proxy`、`ipv6 = true`、`dns-server = 223.5.5.5, 119.29.29.29` 与 **`encrypted-dns-server = https://223.5.5.5/dns-query, https://1.12.12.12/dns-query`**）。
- **Loon**：将 `dist/loon/rules-snippet.conf` 分别粘贴进配置的 `[Rule]` 与 `[Remote Rule]` 区（完全符合 Loon 原生语法，无 `DOMAIN-SET`），并按文件顶部注释在 Loon `[General]` 中同步配置纯 IP DoH、`ipv6 = true` 与 `disable-stun = true`；如需屏蔽 QUIC，请在 `[Proxy]` / `[Remote Proxy]` 节点或订阅参数中添加 `block-quic=true`。

> **💡 长期免维护提示**：日常无需任何手动改动（上游规则每日自动更新）。只有偶尔发现漏网域名时才需要编辑 `custom.yaml` 并推送，CI 会秒级重建全部 9 份 `dist/` 产物；若后续希望主力客户端也能省去手工复制，可为本私有库生成一个仅具 `Contents: Read-only` 权限的 Fine-Grained PAT 用于主力客户端拉取 Raw 配置（绝不泄露任何节点密码或订阅链接）。

---

## 长期运维排障速查（未来几年需要维护时看这里）

| 场景 / 告警现象 | 处理方式 | 需要改的文件 |
| --- | --- | --- |
| 某国内 App（如短剧/视频 PCDN）个别资源误走代理 | 看客户端日志找到漏网域名，加进 `direct_domains`，推送后 CI 自动同步全部 7 端 | 仅 `custom.yaml` |
| 某海外/AI 新服务误走直连 | 加进 `proxy_domains`，推送后 CI 自动同步全部 7 端 | 仅 `custom.yaml` |
| 收到 `[Alert] Proxy Rules Upstream Check Failed`（某 CDN 抖动或上游改路径） | 换 CDN 镜像只改第 1 处 `JSDELIVR_HOST`；换单条规则链接改 `APPLE_RULES_URLS` / `SINGBOX_SRS_URLS` / `GEOX_URLS` | 仅 `scripts/build.py` 顶部常量 |
| 本地修改后自检 | `python scripts/build.py && python -m unittest discover -s tests -v` | 零外部依赖 |
| Python / Actions 大版本到期（2030 年后） | 升级 `python-version` 与 `actions/*@v*` | `.github/workflows/build.yml` |
