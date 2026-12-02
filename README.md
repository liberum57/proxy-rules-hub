# proxy-rules-hub（个人私有 · 全球主流代理软件 0 DNS 泄露一劳永逸规则库）

**1 份数据源（`custom.yaml`）→ 6 大生态、8 份 0 DNS 泄露同步产物**，覆盖市面上几乎全部主流代理软件与内核：
- **Clash Verge Rev / Mihomo Party / FlClash**（`dist/clash-verge/Script.js`）
- **OpenClash / Clash Meta for Android (CMFA) / Stash / 任意 Mihomo 内核**（`dist/mihomo/override.yaml`）
- **v2rayN / v2rayNG（Xray & sing-box 双内核，含配套 0 泄露 DNS）**（`dist/v2rayn/routing.json` + `dns-xray.json` + `dns-singbox.json`）
- **sing-box 1.12+ 原生客户端（iOS SFI / Android SFA / GUI.for.SingBox / 软路由，完整 `dns + route`）**（`dist/sing-box/route.json`）
- **Shadowrocket（小火箭 iOS，全部 IP 规则内联 `no-resolve`）**（`dist/shadowrocket/rules.conf`）
- **Surge / Loon（iOS / macOS `[Rule]` 规则段）**（`dist/surge-loon/rules-snippet.conf`）

核心设计原则：
- **全端 0 DNS 泄露红队加固**：
  - Mihomo / sing-box / Xray 默认 DNS 兜底全部走海外加密 DoH（`1.1.1.1` / `8.8.8.8` 经代理通道），禁用 IPv6 防止 AAAA 泄露；
  - Shadowrocket / Surge / Loon 全部 IP 规则显式内联 `,no-resolve`，且所有远程 `RULE-SET` / `DOMAIN-SET` 均为纯域名（0 隐藏 IP 规则），彻底杜绝未知域名触发本地国内 DNS 解析。
- **极简零漏 + 每日自动进化**：根治 `geosite:cn` 裸 `.ms` 漏洞与 219 处中海外域名重叠，精准拦截海外 QUIC 且保留国内 QUIC；底层全端对接 `MetaCubeX/meta-rules-dat` + `Loyalsoldier/surge-rules` 每日自动更新。
- **换节点一劳永逸**：规则与节点彻底解耦，每个软件只需首次导入 1 次，之后换 VPS / 机场永不再碰规则。

> **⚠️ 重要安全约定**：本仓库保持 **Private（私有）**，且**切勿写入任何节点密码、UUID 或机场订阅链接**。

---

## 目录结构

```text
proxy-rules-hub/
├── custom.yaml                         # 唯一需要编辑的文件（自定义直连/代理/屏蔽域名）
├── scripts/build.py                    # 零依赖构建脚本（python3 scripts/build.py）
├── .github/workflows/build.yml         # GitHub Actions 自动构建 + JS/JSON/YAML/防DNS泄露全校验
└── dist/
    ├── clash-verge/Script.js           # Clash Verge Rev / Mihomo Party / FlClash 全局脚本
    ├── mihomo/override.yaml            # OpenClash / CMFA / Stash / Mihomo 纯 YAML 覆写
    ├── v2rayn/
    │   ├── routing.json                # v2rayN / v2rayNG 剪贴板一键导入路由 JSON
    │   ├── dns-xray.json               # v2rayN Xray 内核 0 泄露分流 DNS
    │   └── dns-singbox.json            # v2rayN sing-box 内核 0 泄露分流 DNS
    ├── sing-box/route.json             # sing-box 1.12+ 完整 0 泄露 dns + route + .srs
    ├── shadowrocket/rules.conf         # Shadowrocket（小火箭 iOS）0 泄露完整配置
    └── surge-loon/rules-snippet.conf   # Surge / Loon [Rule] 0 泄露规则段直贴复用
```

---

## 各端首次配置指南（每端只配 1 次，之后换节点永不动规则）

### 1. Clash Verge Rev / Mihomo Party / FlClash
1. 复制 `dist/clash-verge/Script.js` 全部内容粘贴到 **全局扩展脚本（Global Extend Script）** 保存。
2. 重新切换或刷新一次当前订阅即生效；以后换任何 VPS / 机场自动接管、自动过滤假节点、多地区含港俄机场自动生成 `AI 专用` 组。

### 2. OpenClash / Clash Meta for Android (CMFA) / Stash（纯 YAML）
1. 使用 `dist/mihomo/override.yaml` 覆盖 `geodata-mode`、`geox-url`、`sniffer`、`dns`、`rules` 段。
2. 确保主代理策略组名为 `PROXY`（如原订阅名称不同，批量替换 `PROXY` 即可）。

### 3. v2rayN（PC） / v2rayNG（Android）
1. **统一 Geo / Rule-Set 源**：在设置中将 `geosite.dat` / `geoip.dat`（以及 sing-box 规则集源）指向 **`MetaCubeX/meta-rules-dat`** 并更新 Geo 文件。
2. **导入路由**：复制 `dist/v2rayn/routing.json` → **设置 → 路由设置** → 新建规则集 → **从剪贴板导入规则** → 设为活动路由。
3. **确保 0 DNS 泄露（二选一）**：
   - **推荐**：打开 **设置 → DNS 设置**，把 `dist/v2rayn/dns-xray.json` 贴进 Xray DNS、把 `dist/v2rayn/dns-singbox.json` 贴进 sing-box DNS；
   - **懒人法**：直接把路由的 **域名策略（domainStrategy）** 设为 **`AsIs`**（前面已有 11 万 `geosite:cn` 域名，绝不触发本地 DNS 查 `geoip:cn`）。

### 4. sing-box 1.12+ 原生客户端（iOS SFI / Android SFA / GUI.for.SingBox / 软路由）
1. `dist/sing-box/route.json` 已同时包含 **完整 0 泄露 `"dns"` 与 `"route"`**（`final: "dns-remote"` 经代理走 `1.1.1.1` DoH，禁用 IPv6）。
2. 直接合入你的 sing-box 主配置，确保 `outbounds` 中存在 `"proxy"` 和 `"direct"` 两个出站标签即可。

### 5. Shadowrocket（小火箭 iOS）
1. 把 `dist/shadowrocket/rules.conf` 发到 iPhone → 共享到 **Shadowrocket** → 底部「配置」页点 `rules.conf` → **使用配置**。
2. 回到首页确认 **全局路由 = 配置**。
3. **防泄露避坑检查**：确认小火箭「设置 → DNS」未手动覆写国内运营商 DNS，且 iOS 系统未开启与代理冲突的「iCloud 私密中继」。

### 6. Surge / Loon（iOS / macOS）
- 将 `dist/surge-loon/rules-snippet.conf` 的 `[Rule]` 段替换进你现有配置的 `[Rule]` 区域即可（主策略组名需为 `PROXY`）。
