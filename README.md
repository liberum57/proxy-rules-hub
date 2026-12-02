# proxy-rules-hub（个人私有 · 全端一劳永逸分流规则库）

一套逻辑打通 **Clash Verge Rev（PC/Mac）**、**v2rayN / v2rayNG（PC/Android）** 与 **Shadowrocket（iOS）**：
- **极简零漏**：核心仅 17 行黄金优先级规则，根治 `geosite:cn` 裸 `.ms` 漏洞与 219 处中海外域名重叠。
- **每日自动进化**：三端底层全部对接 `MetaCubeX/meta-rules-dat` + `Loyalsoldier/surge-rules` 社区自动编译库，新 AI / 新 CDN 自动更新。
- **换节点一劳永逸**：规则与节点彻底解耦，每个软件只需首次导入 1 次，之后随便换 VPS / 机场永不再碰规则。
- **单一数据源**：只需编辑根目录 [custom.yaml](./custom.yaml)，GitHub Actions 自动同步生成三端最新文件到 `dist/`。

> **⚠️ 重要安全约定**：本仓库请保持 **Private（私有）**，且**不要写入任何节点密码、UUID 或机场订阅链接**。

---

## 目录结构

```text
proxy-rules-hub/
├── custom.yaml                     # 唯一需要编辑的文件（自定义直连/代理/屏蔽域名）
├── scripts/build.py                # 零依赖构建脚本（python3 scripts/build.py）
├── .github/workflows/build.yml     # GitHub Actions 自动构建与语法校验
└── dist/
    ├── clash-verge/Script.js       # Clash Verge Rev 全局扩展脚本
    ├── v2rayn/routing.json         # v2rayN / v2rayNG 剪贴板一键导入路由 JSON
    └── shadowrocket/rules.conf     # Shadowrocket（小火箭）配置文件
```

---

## 各端首次配置指南（每端只配 1 次，之后换节点永不动规则）

### 1. 电脑端：Clash Verge Rev（以及 FlClash / Mihomo 系）
1. 复制 `dist/clash-verge/Script.js` 全部内容。
2. 打开 Clash Verge Rev → **订阅** → 找到 **全局扩展脚本（Global Extend Script）** → 粘贴并保存。
3. 重新点击一次当前订阅（刷新配置）即刻生效。
4. **以后换新节点 / 换机场 / 订阅自动更新**：照常导入并切换订阅即可，全局脚本自动生效、自动过滤假节点、多地区含港俄机场自动生成 `🤖 AI 专用` 组。

### 2. 电脑端：v2rayN（及安卓端 v2rayNG）
1. **统一 Geo 数据源**（关键，确保 `geosite:category-ai-!cn` / `@cn` 与 Clash Verge 完全一致）：
   - 打开 v2rayN → **设置 → 参数设置 → 核心基础设置 / Geo 文件源**，将 `geosite` / `geoip` 更新源设为 **`MetaCubeX/meta-rules-dat`**（或手动从 `https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/` 更新 `geosite.dat` 和 `geoip.dat`）。
   - 点顶部菜单 **检查更新 → 更新 Geo 文件**。
2. **一键导入路由规则**：
   - 复制 `dist/v2rayn/routing.json` 全部内容。
   - 打开 **设置 → 路由设置** → 勾选「启用路由高级功能」→ 新建规则集（例如命名 `一劳永逸-极简`）→ 双击进入 → **导入规则 → 从剪贴板导入规则** → 保存并设为活动路由。
3. **以后换新节点 / 换订阅**：直接切换节点即可，路由规则永久生效。

### 3. 手机端：Shadowrocket（小火箭 iOS）
> **关于私有仓库的特别说明**：因为仓库是 **Private（私有）** 的，`jsDelivr` 和未鉴权的 GitHub Raw 链接无法直接读取私有仓库里的 `rules.conf`。因此推荐直接**本地导入一次 `dist/shadowrocket/rules.conf`**（AirDrop / iCloud / 微信文件传输助手发到 iPhone → 点击文件 → 分享到 Shadowrocket → 点击「使用配置」）。
> - **仍然会自动每日进化**：虽然 `rules.conf` 是本地导入，但它内部引用的所有 `RULE-SET` 和 `DOMAIN-SET` 全部指向公开的 `MetaCubeX` + `Loyalsoldier` CDN，小火箭会自动定期拉取最新规则库。
> - **以后换新节点 / 换机场**：只在小火箭首页扫码或导入新订阅，底部「配置」页的规则永远不用动。

---

## 如何推送到你的私有 GitHub 仓库

1. 在 GitHub 网页新建一个仓库：
   - Repository name：`proxy-rules-hub`
   - Visibility：**务必选择 `Private`（私有）**
   - 不要勾选初始化 README / .gitignore（保持空仓库）。
2. 在本目录打开终端运行：

```powershell
git init -b main
git add .
git commit -m "init: multi-client proxy rules hub"
git remote add origin https://github.com/liberum57/proxy-rules-hub.git
git push -u origin main
```

以后需要增删某条个人特例域名时，直接在 GitHub 网页编辑 `custom.yaml` 提交，Actions 会在 10 秒内自动重新构建并更新 `dist/` 下三端文件。
