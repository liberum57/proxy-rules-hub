# proxy-rules-hub（个人私有 · 全球主流代理软件全端一劳永逸分流规则库）

**1 份数据源（`custom.yaml`）→ 6 套自动同步产物**，覆盖市面上几乎全部主流代理软件与内核：
- **Clash Verge Rev / Mihomo Party / FlClash**（`dist/clash-verge/Script.js`）
- **OpenClash / Clash Meta for Android (CMFA) / Stash / 任意 Mihomo 内核**（`dist/mihomo/override.yaml`）
- **v2rayN / v2rayNG（Xray & sing-box 双内核）**（`dist/v2rayn/routing.json`）
- **sing-box 1.11+/1.12+ 原生客户端（iOS SFI / Android SFA / GUI.for.SingBox / 软路由）**（`dist/sing-box/route.json`）
- **Shadowrocket（小火箭 iOS）**（`dist/shadowrocket/rules.conf`）
- **Surge / Loon（iOS / macOS `[Rule]` 规则段）**（`dist/surge-loon/rules-snippet.conf`）

核心设计原则：
- **极简零漏**：核心仅 17 条黄金优先级规则，根治 `geosite:cn` 裸 `.ms` 漏洞与 219 处中海外域名重叠，精准拦截海外 QUIC 且不误伤国内 QUIC。
- **每日自动进化**：全端底层全部对接 `MetaCubeX/meta-rules-dat`（`.dat`/`.srs`/`.list`）与 `Loyalsoldier/surge-rules`（iOS 低内存 `DOMAIN-SET`）社区自动编译库，不绑定已归档仓库。
- **换节点一劳永逸**：规则与节点彻底解耦，每个软件只需首次导入 1 次，之后换 VPS / 机场永不再碰规则。
- **单一数据源**：只需编辑根目录 [custom.yaml](./custom.yaml)，GitHub Actions 10 秒内自动同步生成全端 6 份最新文件并校验语法。

> **⚠️ 重要安全约定**：本仓库保持 **Private（私有）**，且**切勿写入任何节点密码、UUID 或机场订阅链接**。

---

## 目录结构

```text
proxy-rules-hub/
├── custom.yaml                         # 唯一需要编辑的文件（自定义直连/代理/屏蔽域名）
├── scripts/build.py                    # 零依赖构建脚本（python3 scripts/build.py）
├── .github/workflows/build.yml         # GitHub Actions 自动构建 + JS/JSON/YAML 全校验
└── dist/
    ├── clash-verge/Script.js           # Clash Verge Rev / Mihomo Party / FlClash 全局脚本
    ├── mihomo/override.yaml            # OpenClash / CMFA / Stash / Mihomo 纯 YAML 覆写
    ├── v2rayn/routing.json             # v2rayN / v2rayNG 剪贴板一键导入路由 JSON
    ├── sing-box/route.json             # sing-box 1.11+/1.12+ 原生路由 + .srs 规则集
    ├── shadowrocket/rules.conf         # Shadowrocket（小火箭 iOS）完整配置
    └── surge-loon/rules-snippet.conf   # Surge / Loon [Rule] 规则段直贴复用
```

---

## 各端首次配置指南（每端只配 1 次，之后换节点永不动规则）

### 1. Clash Verge Rev / Mihomo Party / FlClash
1. 复制 `dist/clash-verge/Script.js` 全部内容。
2. 打开客户端 → **全局扩展脚本（Global Extend Script / 全局覆写脚本）** → 粘贴保存。
3. 重新切换或刷新一次当前订阅即生效；以后换任何 VPS / 机场自动接管、自动过滤假节点、多地区含港俄机场自动生成 `🤖 AI 专用` 组。

### 2. OpenClash / Clash Meta for Android (CMFA) / Stash（纯 YAML）
1. 使用 `dist/mihomo/override.yaml` 作为覆写配置（或在合并配置时覆盖 `geodata-mode`、`geox-url`、`sniffer`、`dns`、`rules` 段）。
2. 确保你的主代理策略组名称为 `PROXY`（如原订阅名称不同，批量替换文件中的 `PROXY` 即可）。

### 3. v2rayN（PC） / v2rayNG（Android）
1. **统一 Geo / Rule-Set 源**：在设置中将 `geosite.dat` / `geoip.dat`（以及 sing-box 规则集源）指向 **`MetaCubeX/meta-rules-dat`**，点击「检查更新 → 更新 Geo 文件」。
2. **导入路由**：复制 `dist/v2rayn/routing.json` → **设置 → 路由设置** → 勾选「启用路由高级功能」→ 新建规则集 → **导入规则 → 从剪贴板导入规则** → 保存并设为活动路由。

### 4. sing-box 原生客户端（iOS SFI / Android SFA / GUI.for.SingBox / 软路由）
1. 适用于 **sing-box 1.11+ / 1.12+**（采用原生 `action: sniff / hijack-dns / reject` + `MetaCubeX/meta-rules-dat@sing` 二进制 `.srs`，每日自动更新）。
2. 将 `dist/sing-box/route.json` 中的 `"route"` 对象直接合入你的 sing-box 主配置，并确保你的出站（`outbounds`）标签包含 `"proxy"` 和 `"direct"`。

### 5. Shadowrocket（小火箭 iOS）
> 因为仓库是 **Private（私有）** 的，直接将 `dist/shadowrocket/rules.conf` 通过 AirDrop / iCloud / 微信文件传输助手发到 iPhone → 用 Shadowrocket 打开 → 点 **「使用配置」**（只需这一次）。
> 内部引用的 9 条 `RULE-SET` / `DOMAIN-SET` 全部指向公开的高速 CDN，小火箭会自动定期更新，换任何节点也无需重导。

### 6. Surge / Loon（iOS / macOS）
- 将 `dist/surge-loon/rules-snippet.conf` 中的 `[Rule]` 段直接替换进你现有配置的 `[Rule]` 区域即可（保留你原有的 `[Proxy]` 与 `[Proxy Group]`，主策略组名需为 `PROXY`）。

---

## 修改自定义规则（10 秒全端同步）
直接在 GitHub 网页编辑根目录 `custom.yaml` 并提交，GitHub Actions 会在 ~10 秒内自动运行 `scripts/build.py`，校验全部 JSON/YAML/JS 语法并将最新 6 端产物提交到 `dist/`。
