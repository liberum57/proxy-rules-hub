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

- Verge 与 FlClash 在 Proxies（代理）里展开 `PROXY`，直接选择一个节点即可固定。多节点时保留 **故障转移**（按顺序，每 120 秒按需检查）和 **最低延迟**（300 秒，50 ms 容差）。选中自动组才让它替你换节点。`GLOBAL` 可单独选择，日常保持 Rule（规则）模式。
- 首次导入或原选择失效时，脚本把 `REJECT` 放在首位以避免静默切换出口。若界面显示 REJECT，请手动选择节点。客户端可能恢复上一次保存的选择，切换或刷新后请核对。相同节点名不能保证同一 IP 或物理服务器。
- 机场使用含 `proxies` 的 Clash YAML，或内联 `proxy-providers.inline.payload`。脚本将内联节点合并并去重，只接受支持的协议和有效地址、端口。不接纳二级 HTTP/file provider、控制器、额外入站、全局 TLS 信任配置及节点级转拨、网卡绑定、自定义 CA/私钥等设置。仅提供二级 provider 时改用机场的普通节点订阅。为兼容常见机场自签名节点且无需换机场后逐个配置，脚本保留节点显式声明的布尔值 `skip-cert-verify`（并自动适配 `sni`/`servername` 与 Hysteria2 `pinSHA256` 别名）；若节点提供了 SHA-256 证书指纹（`fingerprint`/`pinSHA256`），则优先执行指纹校验并移除 `skip-cert-verify`；未声明 `skip-cert-verify: true` 的自建/正规证书节点默认严格校验 TLS。客户端拉取脚本与网站端到端 HTTPS 证书校验始终保持开启。
- 机场与自建配置可以来回切换，节点列表各自独立。FlClash 自建节点请用可绑定脚本的本地 YAML 文件配置，内置 Custom（自定义）配置的生成路径不执行这份扩展脚本。

## Windows 11

1. 保持 Rule（规则）、TUN Mode（虚拟网卡）、Strict Route（严格路由）、IPv6 开启。额外 DNS Override（DNS 覆写）和 System Proxy（系统代理）关闭。全局扩展脚本适用于各配置，单配置的扩展脚本或合并项仍可能二次覆盖，保持空白。
2. 双击 `tools/Update-VergeScript.cmd`。它要求干净的 main 工作树、指定 origin 和已验证的 main 提交，校验脚本与节点策略后用 Mihomo 做离线语法检查。需 Node.js、Git、GeoIP、GeoSite 和本机内核。自定义内核路径可用 `MIHOMO_BIN`。
3. 更新后在 Profiles（订阅）点击 Reactivate Profile（重新激活订阅），返回命令窗口按 Enter 核验。失败时有备份且文件未被再次改动才自动恢复磁盘副本，恢复后仍需再次激活并核对内核。核对前暂停敏感会话。直接运行 PS1 仅同步文件，便于 AI 按步骤操作。
4. `tools/Rollback-VergeScript.cmd` 默认跳过撤销副本、失败副本、同内容及无标记的旧备份。保留最近 10 份，正式回滚要求文件可追溯到 main 历史。使用 `Test-VergeScriptSync.ps1 -ReferenceScript <已验证版本文件>` 核对旧版。
5. [AI-TUN-Guard](tools/windows-ai-tun-guard/README.md) 单独安装。同步 JS 不会升级其受保护副本。它按程序路径和本地源地址保护，浏览器及其他程序代发流量不在承诺范围。关闭 TUN 前退出敏感会话。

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

### Shadowrocket 去广告模块

三个远程模块独立于 `rules.conf`，不会随主配置自动安装。Windows 和 Android 无需导入。日常只启用前两项，保留原有节点、DNS 和 `Config（配置）` 路由模式。

| 模块 | 建议 | 远程地址（复制链接） |
|---|---|---|
| 基础去广告 | 开。8 款 App 的 26 个精确主机 | [shadowrocket-startup-ads.module](https://raw.githubusercontent.com/liberum57/proxy-rules-hub/main/modules/shadowrocket-startup-ads.module) |
| 广告联盟 | 开。5 家联盟的 15 个广告域名后缀 | [shadowrocket-ad-sdks.module](https://raw.githubusercontent.com/liberum57/proxy-rules-hub/main/modules/shadowrocket-ad-sdks.module) |
| 开屏增强 | 默认不添加。只在微博、哔哩哔哩或小红书仍有开屏广告且接受解密时使用 | [shadowrocket-startup-enhanced.module](https://raw.githubusercontent.com/liberum57/proxy-rules-hub/main/modules/shadowrocket-startup-enhanced.module) |

1. 在 `Config（配置）→ Modules（模块）→ +` 逐条粘贴地址，点 `Download（下载）`，核对开关。前两项都不需要证书。**旧用户**先刷新已有的两项，旧开屏地址更新后就是基础版。按地址核对，避免重复导入。若另装了本地试用版或仍有旧版副本，先停用它们。
2. `Settings（设置）→ Modules（模块）→ Auto Background Update（自动后台更新）` 可设为 `1 day（1 天）`。模块、主配置和机场订阅各自更新。后台刷新可能延迟，首次升级请手动确认模块内容。
3. 看广告解锁失败时单独关闭广告联盟。基础版只拦指定主机，同一主机上的非开屏广告也可能受影响。关闭对应模块、重开目标 App 即可对照。遇到缓存或共用业务接口时可能仍有广告。
4. **可选增强**只处理微博两个开屏请求、哔哩哔哩开屏列表、小红书两个配置接口。仅对 `app.bilibili.com`、`edith.xiaohongshu.com`、`edith.rnote.com` 禁用 QUIC。HTTPS 解密范围为这三个主机加 `bootrealtime.uve.weibo.com` 和 `bootpreload.uve.weibo.com`，同主机的其他请求也可能被本机解密。此模块不自带证书、远程脚本或启用解密指令。
5. 确需增强时，先审查全部已启用模块及配置的解密列表。仅使用自己本机生成的 CA。入口为当前配置的 `ⓘ → HTTPS Decryption（HTTPS 解密）→ Certificate（证书）→ Generate New CA Certificate（生成新的 CA 证书）`。安装后按 [Apple 的信任说明](https://support.apple.com/zh-cn/102390)核对并信任自己的证书，启用当前配置的 HTTPS 解密和增强模块。证书及私钥仅留本机。更新或切换主配置后重新核对。出现证书错误、登录或播放异常，先停用增强模块。若仅为去广告开启过解密且不再需要，可一并关掉解密和对应证书的信任。

参考 [Shadowrocket 社区手册](https://github.com/LOWERTOP/Shadowrocket)、[开屏接口与局限](https://github.com/osuphi/shadowrocket-startup-ads/blob/main/Coverage.md)。小火箭真实命中率、启动时间和正常功能须在设备上验证。

## 分流边界

端口 53 和 853 规则约束进入普通规则匹配的连接。VPN 排除路由、应用内置 DoH 和断开 VPN 后的流量另受系统控制。Windows 和 Android 的联网探测及局域网保留系统解析例外。显式保护海外及 AI 域名，使用纯 IP DoH 作为外部解析器。Mihomo 对每条 PROXY 规则追加同条件 REJECT，阻止不支持 UDP 的节点回落直连。国内裸 IP 与私网允许直连，其他未匹配的 IPv6 地址拒绝。海外域名在进入 IP 规则之前可走代理。Shadowrocket 的 `proxy-dns-server` 用于节点引导，`direct-dns-server` 用于直连域名，代理侧 QUIC 受限。

## 构建与告警

日常只编辑 `custom.yaml`。使用 GitHub noreply 提交身份，首次克隆可用 `git config --local core.hooksPath .githooks` 开启本地提交前检查。不要依赖公开推送后的 CI 保护已泄露内容。

```powershell
python -W error scripts/build.py
python -m unittest discover -s tests -v
python scripts/check_public.py --staged
python scripts/health.py
```

### 单一 `main` 分支

仓库只保留 `main` 一个分支（不再维护额外的 `stable` 分支）。修改 `custom.yaml` 或脚本后，先在本地跑完上述构建、回归测试（含真实 Mihomo）与隐私扫描，确认通过后再推送到 `origin/main`；推送会自动触发 GitHub Actions 的 `build` 和 `guard-tests`，待绿灯后在电脑端运行 `tools/Update-VergeScript.cmd` 同步（手机端按每日周期自动拉取 `main`）。

### 每日巡检和通知

- 每天新加坡时间 10:17 计划运行（仅在 GitHub 云端 Linux Runner 执行，不含离线的 `guard-tests` Windows 云端作业；`guard-tests` 仅在推送、PR 与手动触发时运行）。检查 HEAD 隐私、生成一致性、真实 Mihomo 分流和 DNS、8 份列表、65 个代表域名、4 个 Geo 数据库及 3 个上游仓库。GitHub 可能延迟调度。
- 分流回归、证书与完整性错误、无效规则立即失败。必要文件 HTTP 404/410 首次发现立即失败，同一任务中该资源持续缺失则只记摘要，恢复后再报。手动和推送检查仍严格验证全部依赖。
- Geo 下载和巡检均会复核临时网络波动及 HTTP 200 的 HTML 拦截页。主 CDN 故障但备用源可用时连续 4 轮报警，全部来源不可用时连续 2 轮报警。两种情况独立计数，避免限流掩盖全面中断。可选资源超时、仓库活跃度、列表规模或分类改变而实际分流正确时仅记摘要。
- 定时任务依据上一次检查注解去重。历史读取失败会重试，仍不可用时保留原计数、推迟普通超时的升级，严重错误继续报告。
- 测试依赖不可用时定时巡检明确标记覆盖不完整，继续执行独立测试。发布检查缺少任何必要依赖都会失败。没有额外的 Issue 告警、恢复评论或发信服务。邮件取决于 [GitHub Actions 通知设置](https://docs.github.com/en/subscriptions-and-notifications/how-tos/managing-github-actions-notifications)。平台级失败和核心测试失败仍可能产生通知。

### 去广告模块巡检

同一工作流中的 `module-health` 在推送到 main、手动运行和每日巡检时独立执行，只读，不会自动合并第三方规则。定时和手动运行还会把三个公开下载地址逐份与当前检出版本比对。

- 本地规则只允许经过审核的内容，核对域名、更新地址、解密主机、QUIC 限制及受保护业务主机。构建测试还会检查开屏路径和 jq 响应样例。脚本、证书、扩大解密范围等未经审核的更改会使检查失败。
- 比对 [秋风](https://github.com/TG-Twilight/AWAvenue-Ads-Rule)、[anti-AD](https://github.com/privacy-protection-tools/anti-AD)、[fmz200](https://github.com/fmz200/wool_scripts) 和 [osuphi](https://github.com/osuphi/shadowrocket-startup-ads) 的内容指纹。只把下载内容作为文本检查，不执行上游脚本。一般变动记录在工作流摘要，关联域名退出参考列表或目标接口改动会显示警告，需人工复核。
- 发布内容不符或格式损坏会直接失败。定时巡检中，文件缺失首次告警，临时不可达连续两轮告警，持续故障沿用已有去重机制。推送和手动运行对下载失败从严处理。
- 模块独立维护在 `modules/`。改动后先审查差异，更新 `scripts/module_audit.py` 中对应的已审核指纹和测试，运行 `python -W error scripts/module_audit.py --online` 与全量测试。本机有 jq 时会运行响应样例，云端强制执行。回滚时一并还原相应指纹及测试。主分流的构建入口、版本标记和每日巡检均保持独立。
