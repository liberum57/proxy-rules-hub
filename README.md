# proxy-rules-hub

面向三台主力设备的个人分流与防泄漏规则中心（单一公开仓库，免 PAT、零第三方依赖、零外部中转服务）：

- **Windows · Clash Verge Rev** & **Android · FlClash** 共用 `dist/clash-verge/Script.js`
- **iPhone · Shadowrocket** 使用 `dist/shadowrocket/rules.conf`（内置原生 `update-url` 自动更新）
- **跨端版本核对清单**：`dist/VERSION.md`
- **Windows AI 桌面端防火墙锁（可选常开）**：`tools/windows-ai-tun-guard/`

核心原则：**机场只提供节点，个人分流规则始终优先**。无论新增、切换、刷新机场订阅或使用自建节点，规则、DNS、IPv6、防泄漏与策略组都由本仓库统一接管。

> **⚠️ 公开仓库安全约定**：本仓库仅存放通用公共分流规则，**严禁写入任何节点密码、UUID、机场订阅链接、私钥、PAT、真实个人邮箱或私人/公司内网域名**（CI 每次提交均自动扫描拦截）。

---

## 一、三端直链速查（免令牌、开代理即可更新）

| 客户端 | 同步方式 | 远端地址 |
| --- | --- | --- |
| **Windows · Clash Verge Rev** | 双击 `tools/Update-VergeScript.cmd`（支持经代理拉取 + 自动备份与回滚） | 本地仓库直连 `origin/main` |
| **Android · FlClash（v0.9.6+）** | 原生远程脚本 URL + 每 24 小时自动同步 + 一键 `Sync` | `https://raw.githubusercontent.com/liberum57/proxy-rules-hub/main/dist/clash-verge/Script.js` |
| **iPhone · Shadowrocket** | 原生远程配置 + `update-url` 每日自动更新 + 一键 `Update Config` | `https://raw.githubusercontent.com/liberum57/proxy-rules-hub/main/dist/shadowrocket/rules.conf` |

> 若在国内未开代理时首次导入手机端，也可临时使用 jsDelivr 镜像 `https://cdn.jsdelivr.net/gh/liberum57/proxy-rules-hub@main/...`（注：Shadowrocket 首次启用后会自动按内置 `update-url` 经代理从 GitHub Raw 实时更新）。

---

## 二、如何一眼核对各设备是否已更新并生效

每次运行 `scripts/build.py` 都会生成三项确定性版本标识（汇总在 [`dist/VERSION.md`](dist/VERSION.md)）：

1. **`source-version`（8 位）**：来自 `custom.yaml`，三端完全一致；相同即表示个人自定义规则已同步。
2. **`rules-version`（12 位）**：各自产物的内容哈希，位于文件第 2 行注释。
3. **`active-marker`（运行态生效标记）**：写入客户端规则列表**第 3 条**（紧跟 `DST-PORT,853` 与 `DST-PORT,53`）：
   - `DOMAIN,ver-<产物前8位>.src-<规则源8位>.rules.invalid,REJECT`
   - 使用 RFC 2606 永久保留的 `.invalid` 域名，不产生任何外连或泄露；只要在客户端 `Rules（规则）` 页面看到最新的 `ver-xxxxxxxx.src-xxxxxxxx`，即证明**运行中的内核已实际加载生效**（而不仅是文件落盘）。

---

## 三、三端首次设置与后续更新

### 1. Windows · Clash Verge Rev（v2.6+）

Verge 的 `Global Extend Script（全局扩展脚本）` 对所有订阅自动生效（换机场、刷订阅、用自建节点都无需重复配置），仓库内置零后台任务的一键同步与回滚工具：

- **一键从 GitHub 同步更新**：双击 `tools/Update-VergeScript.cmd`（或运行 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Sync-VergeScript.ps1`）
  - 国内外均可用：TUN 开启时自动经当前代理拉取 GitHub；若关闭 TUN 且本地混合端口监听，自动回退通过 Verge 本地代理拉取。
  - **失败保留旧版**：写入前自动校验 JS 语法、`main()` 核心安全策略与 `verge-mihomo.exe -t`，任何校验或网络失败都不会修改现有 `Script.js`。
  - **自动备份**：更新前自动保存带版本号和时间戳的备份（保留最近 10 份）。
  - 更新完成后，在 Verge 的 `Profiles（订阅）` 点一次 **`Reactivate Profile（重新激活订阅）`** 即可让运行中内核加载新规则。
- **一键回滚**：双击 `tools/Rollback-VergeScript.cmd`（或 `Sync-VergeScript.ps1 -Action rollback`），校验并恢复上一版，再点 `Reactivate Profile（重新激活订阅）`。
- **一键三方核对**：运行 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Test-VergeScriptSync.ps1`，同时核对仓库、本机 `profiles\Script.js`、运行 YAML DNS 与运行中 Mihomo 内核的 `active-marker` 和全部规则。
- **Verge 关键开关**：`Rule（规则）` 模式、开启 `TUN Mode（虚拟网卡模式）`、`Strict Route（严格路由）`、`IPv6`、`Auto Launch（开机启动）`；关闭额外 `DNS Override（DNS 覆写）` 与 `System Proxy（系统代理）`。`PROXY` 多节点默认用 `故障转移`（按订阅顺序主备，120s 检查），另有 `最低延迟`（300s，50ms 容差），也可手选固定节点。

### 2. Android · FlClash（v0.9.6+ / 推荐 v0.9.7+）

FlClash v0.9.6+ 原生支持远程脚本 URL、代理运行时自动走当前节点拉取、与资源同周期自动更新以及失败保留旧版：

1. **首次导入远程脚本**：进入 `Tools（工具）→ Scripts（脚本）→ +（添加）→ Import URL（从 URL 导入）`，粘贴：
   ```text
   https://raw.githubusercontent.com/liberum57/proxy-rules-hub/main/dist/clash-verge/Script.js
   ```
2. **绑定脚本**：进入 `Profiles（配置）→ 当前订阅 → Extend（扩展）→ Script（脚本）`，选中刚导入的脚本并重新应用。以后刷新同一机场订阅会自动保留绑定；仅在**新增全新机场订阅**时点选一次已有脚本即可。
3. **开启自动更新（Geo + 脚本同步）**：进入 `Tools（工具）→ Resources（资源）`，打开 `Auto Update（自动更新）`，将间隔设为 `24` 小时，确认 GeoIP / GeoSite 源为 `MetaCubeX`。
4. **日常一键更新与回滚**：
   - 一键更新全部资源与脚本：`Tools（工具）→ Resources（资源）→ Update（更新）`；或单独更新脚本：`Tools（工具）→ Scripts（脚本）→ 菜单 → Sync（同步）`（成功后自动重新应用，失败时保留旧脚本）。
   - 回滚：在 GitHub 回退提交后点 `Sync（同步）`，或在脚本菜单 `URL` 中将 `/main/` 临时改为指定提交哈希。
5. **关键设置**：`Rule（规则）` 模式；在 `Network（网络）→ VPN` 中开启 **`VPN`**、**`IPv6`** 与 **`DNS Hijacking（DNS 劫持）`**（Android 版没有独立的桌面 TUN 开关，`VPN` 即是系统 TUN 虚拟网卡；下方 `Bypass Private Route（绕过私有路由）` 保持默认开启，仅排除纯局域网私网段不影响公网防泄漏）；在 `DNS` 页保持空白（不添加任何覆写项，即可原样使用脚本内置纯 IP DoH）；系统 `Private DNS（私人 DNS）` 设为 `Off（关闭）`。

### 3. iPhone · Shadowrocket（小火箭）

Shadowrocket 天然做到**节点与规则完全解耦**：所有机场订阅和自建节点只添加到 `Home（首页）→ 右上角 + → Type（类型）→ Subscribe（订阅）`（切勿把机场 Clash 订阅当作配置文件导入 `Config`），切换/新增/刷新机场订阅均不影响规则。

1. **首次导入**：保持代理已连接，进入 `Config（配置）→ 右上角 +`，粘贴：
   ```text
   https://raw.githubusercontent.com/liberum57/proxy-rules-hub/main/dist/shadowrocket/rules.conf
   ```
   点 `Download（下载）` → 点下载好的文件名 → **`Use Config（使用配置）`**。
2. **启用配置模式与自动更新**：
   - `Home（首页）→ Global Routing（全局路由）` 选 **`Config（配置）`**。
   - iOS `Settings（设置）→ General（通用）→ Background App Refresh（后台 App 刷新）` 开启总开关与 Shadowrocket。
   - Shadowrocket `Settings（设置）→ Config（配置）` 开启 **`Auto Background Update（自动后台更新）`**（间隔 `1` 天）；在 `GeoLite2 Database（GeoLite2 数据库）` 开启自动更新。
3. **一键更新与回滚**：
   - 一键更新：点 `Config（配置）` 中该文件 → **`Update Config（更新配置）`**（同时按内置 `update-url` 同步最新 `.conf` 与全部 8 份远程规则集；网络失败时原生保留旧版配置）。
   - 回滚：在 GitHub 回退提交后再点 `Update Config（更新配置）`，或临时在 `Config（配置）` 中切回旧副本。

---

## 四、核心隐私、安全与分流保护范围

- **机场完全降级为节点提供者**：`Script.js` 覆盖机场 `proxy-groups`、`dns`、`rules`、`sniffer`、`tun`，清理 `hosts`、`rule-providers`、`sub-rules`、`listeners`、`tunnels`、`ebpf`、`routing-mark`、`interface-name`、`ntp`，强制 `allow-lan: false`；过滤流量/到期信息节点并避免同名节点冲突；空订阅时自动进入 fail-closed 阻断外网且不依赖 Geo 数据库。
- **自定义规则最高优先级**：`custom.yaml`（`reject > proxy > direct`）位于 `@cn` 与全部上游规则之前，保护 Steam 创意工坊、Apple Intelligence、海外登录/源码下载与国内视频 PCDN。
- **DNS 与防泄漏**：全端纯 IP 加密 DoH（国内 `223.5.5.5` / `1.12.12.12`，海外 `1.1.1.1` / `8.8.8.8` 经代理），`dns.ipv6: false`，规则式 Fake-IP，显式拦截进入普通路由的 TCP/UDP 853 与 53，精准阻断海外 QUIC（UDP 443），`GEOIP,CN,DIRECT,no-resolve` 之后阻断剩余海外 IPv6（`::/0`），Mihomo 每条 `PROXY` 规则均配对同名 `REJECT` 防止不支持 UDP 的节点回落直连。
- **Windows AI-TUN-Guard**：完整保留于 [`tools/windows-ai-tun-guard/`](tools/windows-ai-tun-guard/README.md)，通过受保护的 SYSTEM 副本与 Windows 防火墙锁定 AI 桌面端仅允许经 TUN 出站。

---

## 五、目录结构与自动化检查

```text
proxy-rules-hub/
├── custom.yaml                         # 唯一日常编辑源（自定义直连/代理/屏蔽域名）
├── scripts/
│   ├── build.py                        # 零依赖构建脚本（生成 JS、CONF 与 VERSION.md）
│   └── audit.py                        # 上游 8 份列表与 4 份 GeoX 资产巡检（含瞬时 CDN 跨源防误报）
├── tests/                              # P0 防泄露、版本标记、工具回滚、Guard 与真实 Mihomo 内核回归测试
├── .github/workflows/build.yml         # Push/PR 自动构建测试与敏感凭据/邮箱扫描；每周一上游巡检
├── tools/
│   ├── Sync-VergeScript.ps1            # Windows Verge 一键从 GitHub 同步、校验、备份与回滚
│   ├── Update-VergeScript.cmd          # 双击一键更新 Verge 全局脚本
│   ├── Rollback-VergeScript.cmd        # 双击一键回滚 Verge 全局脚本
│   ├── Test-VergeScriptSync.ps1        # 三方只读核验（仓库 vs 本机脚本 vs 运行中 Mihomo 内核）
│   ├── verge-runtime.cjs               # Verge 运行态 YAML 规则与 DNS 精确比对器
│   └── windows-ai-tun-guard/           # Windows AI 桌面端防直连防火墙工具
└── dist/
    ├── clash-verge/Script.js           # Clash Verge Rev / FlClash 共用脚本
    ├── shadowrocket/rules.conf         # Shadowrocket 完整配置（内置原生 update-url）
    └── VERSION.md                      # 三端版本与生效标记对照表
```

### GitHub Actions 检查说明

- **Push / PR 到 `main`**：执行敏感凭据与个人邮箱扫描、`build.py` 零警告构建、Windows Guard 离线测试、JS 语法检查与真实 Mihomo 内核路由/DNS/故障转移/UDP 防回落回归测试；直接推送修改 `custom.yaml` 时自动重建并提交 `dist/`。
- **每周一（新加坡时间 10:17）与手动触发**：仅巡检实际使用的 8 份 Shadowrocket 列表、4 份 GeoX 二进制与 3 个上游 GitHub 仓库（规则白名单、65 个代表性域名分流、条目数基线与仓库活跃度）。遇到 `cdn.jsdelivr.net` 瞬时 403/5xx 时先跨源复核并记为警告，避免误报邮件；仅在 404、规则越权、分流异常、仓库归档或跨源持续不可达时报错并维护单一去重告警 Issue。

---

## 六、长期维护速查

| 场景 | 处理方式 |
| --- | --- |
| 新增/修改直连、代理或屏蔽域名 | 只改 `custom.yaml`（**仅限公共网站域名**；本地运行 `python -W error scripts/build.py && python -m unittest discover -s tests -v`，或直接在 GitHub 网页/App 提交由 CI 自动构建） |
| 核对三端是否同步生效 | 对照 `dist/VERSION.md` 与各端规则列表第 3 条 `ver-xxxxxxxx.src-xxxxxxxx.rules.invalid` |
| 切换上游 CDN 镜像或单条列表 | 仅改 `scripts/build.py` 顶部的 `JSDELIVR_HOST` / `GEOX_URLS` / `SHADOWROCKET_RULES_URLS` |
