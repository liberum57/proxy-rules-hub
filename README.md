# proxy-rules-hub

面向三台主力设备的个人分流与防泄漏规则中心（单一私有仓库，零第三方依赖，零外部中转服务）：

- **Windows · Clash Verge Rev** & **Android · FlClash** 共用 `dist/clash-verge/Script.js`
- **iPhone · Shadowrocket** 使用 `dist/shadowrocket/rules.conf`
- **跨端版本核对清单**：`dist/VERSION.md`
- **Windows AI 桌面端防火墙锁（可选常开）**：`tools/windows-ai-tun-guard/`

核心原则：**机场只提供节点，个人分流规则始终优先**。无论新增、切换、刷新机场订阅或使用自建节点，规则、DNS、IPv6、防泄漏与策略组都由本仓库统一接管。

> **⚠️ 安全约定**：本仓库保持 **Private（私有）**，**严禁写入任何节点密码、UUID、机场订阅链接、私钥或 GitHub PAT**。

---

## 一、如何一眼核对各设备是否已更新并生效

每次运行 `scripts/build.py` 都会生成三项确定性版本标识（汇总在 [`dist/VERSION.md`](dist/VERSION.md)）：

1. **`source-version`（8 位）**：来自 `custom.yaml`，三端完全一致；相同即表示个人自定义规则已同步。
2. **`rules-version`（12 位）**：各自产物的内容哈希，位于文件第 2 行注释。
3. **`active-marker`（运行态生效标记）**：写入客户端规则列表**第 3 条**（紧跟 `DST-PORT,853` 与 `DST-PORT,53`）：
   - `DOMAIN,ver-<产物前8位>.src-<规则源8位>.rules.invalid,REJECT`
   - 使用 RFC 2606 永久保留的 `.invalid` 域名，不产生任何外连或泄露；只要在客户端 `Rules（规则）` 页面看到最新的 `ver-xxxxxxxx.src-xxxxxxxx`，即证明**运行中的内核已实际加载生效**（而不仅是文件落盘）。

---

## 二、三端同步架构与操作指南

> **手机端私仓鉴权准备（仅一次）**：在 GitHub `Settings（设置）→ Developer settings（开发者设置）→ Personal access tokens（个人访问令牌）→ Fine-grained tokens（细粒度令牌）` 生成一个**只读令牌**：
> - `Repository access`：`Only select repositories` → 仅选 `liberum57/proxy-rules-hub`
> - `Repository permissions`：仅 `Contents: Read-only`（其余全部 `No access`）
> - 仅保存在密码管理器与手机客户端本地，**绝不写入仓库**。

### 1. Windows · Clash Verge Rev（v2.6+）

Verge 的 `Global Extend Script（全局扩展脚本）` 对所有订阅自动生效（换机场、刷订阅、用自建节点都无需重复配置），但客户端本身不支持远程 URL 拉取全局脚本，因此仓库内置了零后台任务的一键同步与回滚工具：

- **一键从 GitHub 同步更新**：双击 `tools/Update-VergeScript.cmd`（或运行 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Sync-VergeScript.ps1`）
  - 国内外均可用：TUN 开启时自动经当前代理拉取 GitHub；若关闭 TUN 且本地混合端口监听，自动回退通过 Verge 本地代理拉取。
  - **失败保留旧版**：写入前自动校验 JS 语法、`main()` 关键安全规则与 `verge-mihomo.exe -t`，任何校验或网络失败都不会修改现有 `Script.js`。
  - **自动备份**：更新前自动保存带版本号和时间戳的备份（保留最近 10 份）。
  - 更新完成后，在 Verge 的 `Profiles（订阅）` 点一次 **`Reactivate Profile（重新激活订阅）`** 即可让运行中内核加载新规则。
- **一键回滚**：双击 `tools/Rollback-VergeScript.cmd`（或 `Sync-VergeScript.ps1 -Action rollback`），校验并恢复上一版，再点 `Reactivate Profile（重新激活订阅）`。
- **一键三方核对**：运行 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Test-VergeScriptSync.ps1`，同时核对仓库、本机 `profiles\Script.js`、运行 YAML DNS 与运行中 Mihomo 内核的 `active-marker` 和全部规则。
- **Verge 关键开关**：`Rule（规则）` 模式、开启 `TUN Mode（虚拟网卡模式）`、`Strict Route（严格路由）`、`IPv6`、`Auto Launch（开机启动）`；关闭额外 `DNS Override（DNS 覆写）` 与 `System Proxy（系统代理）`。`PROXY` 多节点默认用 `故障转移`（按订阅顺序主备，120s 检查），另有 `最低延迟`（300s，50ms 容差），也可手选固定节点。

### 2. Android · FlClash（v0.9.6+ / 推荐 v0.9.7+）

FlClash v0.9.6+ 原生支持远程脚本 URL、Basic Auth 鉴权、自动走当前代理拉取、与资源同周期自动更新以及失败保留旧版：

1. **首次导入远程脚本**：进入 `Tools（工具）→ Scripts（脚本）→ +（添加）→ Import URL（从 URL 导入）`，粘贴：
   ```text
   https://liberum57:<你的细粒度只读PAT>@raw.githubusercontent.com/liberum57/proxy-rules-hub/main/dist/clash-verge/Script.js
   ```
   FlClash 会自动把 URL 中的凭据转为 `Authorization: Basic` 请求头，且在开启代理时自动通过当前节点请求（国内外均可用）。
2. **绑定脚本**：进入 `Profiles（配置）→ 当前订阅 → Extend（扩展）→ Script（脚本）`，选中刚导入的脚本并重新应用。以后刷新同一机场订阅会自动保留绑定；仅在**新增全新机场订阅**时点选一次已有脚本即可。
3. **开启自动更新（Geo + 脚本同步）**：进入 `Tools（工具）→ Resources（资源）`，打开 `Auto Update（自动更新）`，将间隔设为 `24` 小时，确认 GeoIP / GeoSite 源为 `MetaCubeX`。
4. **日常一键更新与回滚**：
   - 一键更新全部资源与脚本：`Tools（工具）→ Resources（资源）→ Update（更新）`；或单独更新脚本：`Tools（工具）→ Scripts（脚本）→ 菜单 → Sync（同步）`（成功后自动重新应用，失败时保留旧脚本）。
   - 回滚：在 GitHub 回退提交后点 `Sync（同步）`，或在脚本菜单的 `URL` 中将 `/main/` 临时改为指定提交哈希。
5. **关键设置**：`Rule（规则）` 模式、开启 `VPN / TUN` 和 `IPv6`；在 `TUN → DNS Hijacking（DNS 劫持）` 覆写中同时配置 `any:53` 和 `tcp://any:53`；关闭 `Override DNS（覆写 DNS）` 和 `Append System DNS（追加系统 DNS）`；系统 `Private DNS（私人 DNS）` 设为 `Off（关闭）`。

### 3. iPhone · Shadowrocket（小火箭）

Shadowrocket 天然做到**节点与规则完全解耦**：所有机场订阅和自建节点都在 `Home（首页）` 添加，分流、DNS、IPv6 与防泄漏完全由 `Config（配置）` 中的 `rules.conf` 接管（切换/新增/刷新机场订阅均不影响规则，注意不要把机场 Clash 订阅当作配置文件导入）。

- **方案 A（优先尝试 · 原生远程配置自动同步）**：
  1. 在 Shadowrocket 处于已连接代理状态时，进入 `Config（配置）→ 右上角 +`，粘贴：
     ```text
     https://liberum57:<你的细粒度只读PAT>@raw.githubusercontent.com/liberum57/proxy-rules-hub/main/dist/shadowrocket/rules.conf
     ```
     点击 `Download（下载）`，然后点击该文件 → `Use Config（使用配置）`。
  2. 进入 `Home（首页）→ Global Routing（全局路由）→ Config（配置）`。
  3. 在 iOS `Settings（设置）→ General（通用）→ Background App Refresh（后台 App 刷新）` 开启 Shadowrocket；在 Shadowrocket `Settings（设置）→ Config（配置）` 开启 `Auto Background Update（自动后台更新）`（间隔 `1` 天），在 `GeoLite2 Database（GeoLite2 数据库）` 开启自动更新。
  4. **一键更新**：点击 `Config（配置）` 中该配置文件 → `Update Config（更新配置）`（拉取最新配置与全部 8 份远程规则集；网络失败时原生保留旧版配置）。因文件内未硬编码无鉴权 `update-url`，更新时会沿用你的原始远程地址。
- **方案 B（原生备选 · 零第三方服务）**：若某版本 iOS `NSURLSession` 对私有库 `raw.githubusercontent.com` 不预发送 Basic 认证导致下载报 `404`，可使用 iPhone 自带 **`Shortcuts（快捷指令）`** 建立一键拉取动作（无需第三方服务、零后台任务）：
  1. `Get Contents of URL（获取 URL 内容）`：`https://api.github.com/repos/liberum57/proxy-rules-hub/contents/dist/shadowrocket/rules.conf`，请求头填 `Authorization: Bearer <你的细粒度只读PAT>` 与 `Accept: application/vnd.github.raw+json`（自动经当前小火箭节点请求）。
  2. 判断返回文本包含 `[General]` 与 `FINAL,PROXY` 后（失败则中止，不覆盖旧配置），`Save File（存储文件）` 到 `iCloud Drive（iCloud 云盘）/Shadowrocket/rules.conf`。
  3. 打开 Shadowrocket `Config（配置）→ iCloud / 本地文件 → Use Config（使用配置）` 生效。

---

## 三、核心隐私、安全与分流保护范围

- **机场完全降级为节点提供者**：`Script.js` 覆盖机场 `proxy-groups`、`dns`、`rules`、`sniffer`、`tun`，清理 `hosts`、`rule-providers`、`sub-rules`、`listeners`、`tunnels`、`ebpf`、`routing-mark`、`interface-name`、`ntp`，强制 `allow-lan: false`；过滤流量/到期信息节点并避免同名节点冲突；空订阅时自动进入 fail-closed 阻断外网且不依赖 Geo 数据库。
- **自定义规则最高优先级**：`custom.yaml`（`reject > proxy > direct`）位于 `@cn` 与全部上游规则之前，保护 Steam 创意工坊、Apple Intelligence、海外登录/源码下载与国内视频 PCDN。
- **DNS 与防泄漏**：全端纯 IP 加密 DoH（国内 `223.5.5.5` / `1.12.12.12`，海外 `1.1.1.1` / `8.8.8.8` 经代理），`dns.ipv6: false`，规则式 Fake-IP，显式拦截进入普通路由的 TCP/UDP 853 与 53，精准阻断海外 QUIC（UDP 443），`GEOIP,CN,DIRECT,no-resolve` 之后阻断剩余海外 IPv6（`::/0`），Mihomo 每条 `PROXY` 规则均配对同名 `REJECT` 防止不支持 UDP 的节点回落直连。
- **Windows AI-TUN-Guard**：完整保留于 [`tools/windows-ai-tun-guard/`](tools/windows-ai-tun-guard/README.md)，通过受保护的 SYSTEM 副本与 Windows 防火墙锁定 AI 桌面端仅允许经 TUN 出站。

---

## 四、目录结构与自动化检查

```text
proxy-rules-hub/
├── custom.yaml                         # 唯一日常编辑源（自定义直连/代理/屏蔽域名）
├── scripts/
│   ├── build.py                        # 零依赖构建脚本（生成 JS、CONF 与 VERSION.md）
│   └── audit.py                        # 上游 8 份列表与 4 份 GeoX 资产巡检（含瞬时 CDN 跨源防误报）
├── tests/                              # P0 防泄露、版本标记、工具回滚、Guard 与真实 Mihomo 内核回归测试
├── .github/workflows/build.yml         # Push/PR 自动构建测试与敏感凭据扫描；每周一上游巡检
├── tools/
│   ├── Sync-VergeScript.ps1            # Windows Verge 一键从 GitHub 同步、校验、备份与回滚
│   ├── Update-VergeScript.cmd          # 双击一键更新 Verge 全局脚本
│   ├── Rollback-VergeScript.cmd        # 双击一键回滚 Verge 全局脚本
│   ├── Test-VergeScriptSync.ps1        # 三方只读核验（仓库 vs 本机脚本 vs 运行中 Mihomo 内核）
│   ├── verge-runtime.cjs               # Verge 运行态 YAML 规则与 DNS 精确比对器
│   └── windows-ai-tun-guard/           # Windows AI 桌面端防直连防火墙工具
└── dist/
    ├── clash-verge/Script.js           # Clash Verge Rev / FlClash 共用脚本
    ├── shadowrocket/rules.conf         # Shadowrocket 完整配置
    └── VERSION.md                      # 三端版本与生效标记对照表
```

### GitHub Actions 检查说明

- **Push / PR 到 `main`**：执行敏感凭据扫描、`build.py` 零警告构建、Windows Guard 离线测试、JS 语法检查与真实 Mihomo 内核路由/DNS/故障转移/UDP 防回落回归测试；直接推送修改 `custom.yaml` 时自动重建并提交 `dist/`。
- **每周一（新加坡时间 10:17）与手动触发**：仅巡检实际使用的 8 份 Shadowrocket 列表、4 份 GeoX 二进制与 3 个上游 GitHub 仓库（规则白名单、65 个代表性域名分流、条目数基线与仓库活跃度）。遇到 `cdn.jsdelivr.net` 瞬时 403/5xx 时先跨源复核并记为警告，避免误报邮件；仅在 404、规则越权、分流异常、仓库归档或跨源持续不可达时报错并维护单一去重告警 Issue。

---

## 五、长期维护速查

| 场景 | 处理方式 |
| --- | --- |
| 新增/修改直连、代理或屏蔽域名 | 只改 `custom.yaml`（本地运行 `python -W error scripts/build.py && python -m unittest discover -s tests -v`，或直接在 GitHub 网页/App 提交由 CI 自动构建） |
| 核对三端是否同步生效 | 对照 `dist/VERSION.md` 与各端规则列表第 3 条 `ver-xxxxxxxx.src-xxxxxxxx.rules.invalid` |
| 切换上游 CDN 镜像或单条列表 | 仅改 `scripts/build.py` 顶部的 `JSDELIVR_HOST` / `GEOX_URLS` / `SHADOWROCKET_RULES_URLS` |
| 手机端只读 PAT 到期轮换 | 在 GitHub 重新生成只读 Fine-grained PAT，更新 FlClash 脚本 URL 与 Shadowrocket 远程配置/快捷指令中的令牌 |
