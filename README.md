# proxy-rules-hub

Windows Clash Verge Rev 与 Android FlClash 共用一份脚本，iPhone Shadowrocket 使用独立配置。国内直连，海外与 AI 共用 `PROXY`。规则源为 `custom.yaml`，只放公共域名。节点、订阅链接、认证信息与私人域名只保留在本机。

## 更新地址

| 客户端 | 用途 | 地址 |
|---|---|---|
| Clash Verge Rev | Windows 按需同步 | `tools/Update-VergeScript.cmd` 读取 `origin/main` |
| FlClash 0.9.7 | 远程扩展脚本 | `https://raw.githubusercontent.com/liberum57/proxy-rules-hub/main/dist/clash-verge/Script.js` |
| Shadowrocket | 远程配置 | `https://raw.githubusercontent.com/liberum57/proxy-rules-hub/main/dist/shadowrocket/rules.conf` |

[版本清单](https://github.com/liberum57/proxy-rules-hub/blob/main/dist/VERSION.md)列出各端规则第 3 条的 `ver-xxxxxxxx.src-xxxxxxxx.rules.invalid`。这条 REJECT 规则不会主动发起请求。`src` 对应解析后的自定义域名，`ver` 对应产物模板。正常与无节点模式共用标记，还需确认所选节点、连接日志和资源更新时间。

## 日常选择节点

- Verge 与 FlClash 日常保持 Rule（规则）模式，在 Proxies（代理）的 `PROXY` 中直接选节点。脚本按订阅顺序列出有效节点，不设自动切换组。节点暂时离线时需手动换节点。`GLOBAL` 保留给全局模式。
- 客户端可恢复上次选择。首次导入、原节点被删除或改名时，若无法恢复选择，默认使用第一个有效节点。切换或更新订阅后请核对实际出口，同名节点也可能换 IP。没有有效节点时，`PROXY` 只显示 `REJECT`，阻断代理流量。
- 机场使用含 `proxies` 的 Clash YAML，或内联 `proxy-providers.inline.payload`。脚本将内联节点合并并去重，只接受支持的协议和有效地址、端口。不接纳二级 HTTP/file provider、控制器、额外入站、全局 TLS 信任配置及节点级转拨、网卡绑定、自定义 CA/私钥等设置。仅提供二级 provider 时改用机场的普通节点订阅。为兼容常见机场自签名节点且无需换机场后逐个配置，脚本保留节点显式声明的布尔值 `skip-cert-verify`（并自动适配 `sni`/`servername` 与 Hysteria2 `pinSHA256` 别名）；若节点提供了 SHA-256 证书指纹（`fingerprint`/`pinSHA256`），则优先执行指纹校验并移除 `skip-cert-verify`；未声明 `skip-cert-verify: true` 的自建/正规证书节点默认严格校验 TLS。客户端拉取脚本与网站端到端 HTTPS 证书校验始终保持开启。
- 机场与自建配置可以来回切换，节点列表各自独立。FlClash 自建节点请用可绑定脚本的本地 YAML 文件配置，内置 Custom（自定义）配置的生成路径不执行这份扩展脚本。

## Windows 11

1. 保持 Rule（规则）、TUN Mode（虚拟网卡）、Strict Route（严格路由）、IPv6 开启。额外 DNS Override（DNS 覆写）和 System Proxy（系统代理）关闭。全局扩展脚本适用于各配置，单配置的扩展脚本或合并项仍可能二次覆盖，保持空白。
2. 双击 `tools/Update-VergeScript.cmd`。需干净的 `main` 工作树、指定的 origin、Git、Node.js、GeoIP、GeoSite 和本机内核（可用 `MIHOMO_BIN` 指定）。工具拉取后先通过 GitHub 公开接口核对该提交的 `build.yml` 推送记录。只有工作流及 `build`、`guard-tests` 两项都成功才快进合并，再校验文件、节点策略和内核语法。无需令牌。CI 排队、失败或接口重试后仍不可用时，保留当前工作树与已安装脚本，稍后再试。本地验证与回滚不依赖该接口。
3. 更新后在 Profiles（订阅）点击 Reactivate Profile（重新激活订阅），返回命令窗口按 Enter 核验。失败时有备份且文件未被再次改动才自动恢复磁盘副本，恢复后仍需再次激活并核对内核。核对前暂停敏感会话。直接运行 PS1 仅同步文件，便于 AI 按步骤操作。
4. `tools/Rollback-VergeScript.cmd` 默认跳过撤销副本、失败副本、同内容及无标记的旧备份。保留最近 10 份，正式回滚要求文件可追溯到 main 历史。使用 `Test-VergeScriptSync.ps1 -ReferenceScript <已验证版本文件>` 核对旧版。
5. [AI-TUN-Guard](tools/windows-ai-tun-guard/README.md) 单独安装。同步 JS 不会升级其受保护副本。它按程序路径和本地源地址保护，浏览器及其他程序代发流量不在承诺范围。关闭 TUN 前退出敏感会话。

核验工具 `tools/Test-VergeScriptSync.ps1` 会比对正在使用的 Geo 下载地址、更新周期和数据模式。GeoIP 或 GeoSite 文件超过 96 小时未修改时，默认用 Node.js 的内置 fetch（建议 Node.js 22 或更新版本）从脚本指定的 CDN 读取相应文件，在本机比较 SHA-256。内容相同就不报过期，无法联网时明确提示未核实。只读检查不覆盖数据库，不上传本机文件。加 `-Offline` 可跳过联网比较。

## Android · FlClash

以下只列需要改动的项，其余保持 v0.9.7 官方默认即可：

1. 进入 `Network（网络）→ VPN`，**开启** `VPN`、`IPv6`、`DNS Hijacking（DNS 劫持）`，**关闭** `System Proxy（系统代理）`、`Allow Bypass（允许绕过）`。安卓系统 `Settings（设置）→ Private DNS（私人 DNS）` 设 `Off（关闭）`；敏感站点 Chrome 关 `Use secure DNS（使用安全 DNS）`。
2. 进入 `Profiles（配置）→ 顶部盒子图标 Profile resources（配置资源）→ Script（脚本）`，导入或改 URL 为上面的 `main` 地址。
3. 每个新机场或自建 YAML 配置长按一次，选 `Extend（扩展）→ Extend script（扩展脚本）` 绑定该脚本（有 `Apply now（立即应用）` 时点它）。原有配置更换节点、刷新订阅或修改脚本 URL 自动沿用绑定。
4. 进入 `Tools（工具）→ Resources（资源）`，开启 `Auto update（自动更新）`，把 `Resource update interval（资源更新间隔）` 设为 `24` 小时（机场订阅更新周期在订阅项另设）。

## iPhone · Shadowrocket

以下只列需要改动的项，其余保持默认即可：

1. 机场订阅和自建节点只添加在 `Home（首页）` 并手动选中固定节点；`Global Routing（全局路由）` 选 `Config（配置）`。
2. `Config（配置）→ +` 下载上面的 `main` 版 `rules.conf` 并点 `Use Config（使用配置）`（配置内置相同 `update-url`，换节点无需重导；点 `Update Config（更新配置）` 可立即同步）。
3. `Settings（设置）→ Proxy（代理）→ Proxy Type（代理类型）` 设为 **`None（无）`**（纯 TUN 模式，不挂本地系统 HTTP 代理），重连一次开关生效。
4. iOS `Settings（设置）→ General（通用）→ Background App Refresh（后台 App 刷新）` 允许 Shadowrocket；应用内 `Settings（设置）→ Config（配置）` 开启 `Auto Background Update（自动后台更新）`，间隔 `1` 天。

## 分流边界

端口 53 和 853 规则约束进入普通规则匹配的连接。VPN 排除路由、应用内置 DoH 和断开 VPN 后的流量另受系统控制。Windows 和 Android 的联网探测及局域网保留系统解析例外。显式保护海外及 AI 域名，使用纯 IP DoH 作为外部解析器。Mihomo 对每条 PROXY 规则追加同条件 REJECT，阻止不支持 UDP 的节点回落直连。国内裸 IP 与私网允许直连，其他未匹配的 IPv6 地址拒绝。海外域名在进入 IP 规则之前可走代理。Shadowrocket 的 `proxy-dns-server` 用于节点引导，`direct-dns-server` 用于直连域名，代理侧 QUIC 受限。

## 构建与告警

日常只编辑 `custom.yaml`。三个分类各写一次，空列表显式写 `[]`。添加域名时去掉 `[]`，另起一行写 `  - example.com`。构建会拒绝缺失或重复分类、空域名、超长域名和跨分类冲突。

使用 GitHub noreply 提交身份。首次克隆后用 `git config --local core.hooksPath .githooks` 启用两个本地钩子。提交前扫描隐私，推送到 `main` 前在临时目录重建待推提交，逐字节核对产物、检查 JS 并运行含真实 Mihomo 的离线测试。缺少依赖或验证失败会停止推送。手机直接读取 `main`，不会等待远端 CI。

```powershell
python -W error scripts/build.py
$env:REQUIRE_MIHOMO_TESTS = '1'
python -m unittest discover -s tests -v
python scripts/check_public.py --staged
python scripts/health.py
```

### 单一 `main` 分支

仓库只保留 `main` 一个分支（不再维护额外的 `stable` 分支）。修改 `custom.yaml` 或脚本后，先在本地跑完上述构建、回归测试（含真实 Mihomo）与隐私扫描，确认通过后再推送到 `origin/main`；推送会自动触发 GitHub Actions 的 `build` 和 `guard-tests`，待绿灯后在电脑端运行 `tools/Update-VergeScript.cmd` 同步（手机端按每日周期自动拉取 `main`）。

### 每日巡检和通知

- 每天新加坡时间 10:17 计划运行。检查 HEAD 隐私、生成一致性、真实 Mihomo 分流和 DNS、8 份列表、4 个 Geo 数据库及 3 个上游仓库。GitHub 可能延迟调度。Windows 的 `guard-tests` 仅在推送、PR 与手动触发时运行。
- 在 [72 个核心样本](tests/service_domains.json)和 [108 个扩展样本](tests/extended_domains.json)之外，自动把 `custom.yaml` 中尚未覆盖的直连域名加入扩展样本，检查 Mihomo 路由、DNS 和 Shadowrocket 分流。联网探测域名按系统 DNS 验证。另用本地回环模拟语音、游戏、组播、IPv6 等 UDP 路径。扩展样本差异在定时任务中仅记摘要，本地和发布验证严格检查。原有核心检查和 Steam 例外保留。
- 部分列表下载失败时仍逐个判断 Shadowrocket 域名。按规则顺序，如果缺失列表命中与跳过会产生不同出口，该域名记为待确认。能确定的分流照常检查，摘要分别列出已检查、待确认与不符数量。模拟只覆盖域名规则，不能证明真实设备连接成功。
- 每日和手动巡检还会匿名下载表中两个手机端文件并逐字节比较。与当前构建不同会再查 GitHub 上的 `main` 文件，以兼容本地尚未推送或巡检期间又有新提交的情况。这里只验证下载地址和文件内容，手机是否加载仍需核对版本标记。
- 分流回归、证书与完整性错误、无效规则立即失败。推送检查严格验证构建依赖。手动巡检经重试仍取不到必要文件也会失败。
- 定时巡检对临时网络错误、下载截断和 HTML 拦截页做重试与复查。上游 CDN 有备用源，手机配置只检查真实下载地址。主地址连续 4 轮不可用时提醒一次，全部来源连续 2 轮不可用时提前提醒或升级。HTTP 404/410 首次发现立即提醒。
- 同一任务按资源去重。文件缺失或全面中断已提醒后，即使 404、410、超时和仅备用源可用交替出现，也只记摘要。主地址恢复后重新计数。其他资源独立计数，分流和完整性错误始终报告。
- 读取最近 10 次已结束的定时任务注解时，跳过取消、超时和未留下可用状态的失败任务。历史读取失败会重试，仍不可用时推迟普通超时的升级，严重错误继续报告。可选资源超时、仓库活跃度、列表规模或分类改变而实际分流正确时仅记摘要。
- 测试依赖不可用时定时巡检明确标记覆盖不完整，继续执行独立测试。发布检查缺少任何必要依赖都会失败。没有额外的 Issue 告警、恢复评论或发信服务。邮件取决于 [GitHub Actions 通知设置](https://docs.github.com/en/subscriptions-and-notifications/how-tos/managing-github-actions-notifications)。平台级失败和核心测试失败仍可能产生通知。

### 定时巡检停用保护

- [每周检查](.github/workflows/schedule-watch.yml)计划在新加坡时间周三 11:43 运行。仅在原仓库的 `main` 上使用内置令牌的 `actions: write` 权限，调用 GitHub 启用接口维护自身和 `build.yml`，不检出代码、不写提交。手动暂停会保留。
- 每周检查只认最近 72 小时内成功的定时巡检，推送和手动运行不计入。发现因不活跃停用时自动恢复，复核状态后补跑一次。读写接口短时失败会重试，补跑请求只发一次。恢复成功不另发通知，无法核验或长期没有成功巡检时通过 Actions 失败通知提醒。
- GitHub [规定公开仓库连续 60 天无活动会暂停定时任务](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/disable-and-enable-workflows)，未保证对已启用任务调用接口会重置计时。若两者均停用，需在 [Actions（操作）](https://github.com/liberum57/proxy-rules-hub/actions) 中对两者分别点 `Enable workflow（启用工作流）`。只停用每周检查即可撤销自动维护。
