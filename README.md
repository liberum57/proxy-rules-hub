# proxy-rules-hub

Windows Clash Verge Rev 与 Android FlClash 共用一份脚本，iPhone Shadowrocket 使用独立配置。国内直连，海外与 AI 共用 `PROXY`。规则源为 `custom.yaml`，只放公共域名。节点、订阅链接、认证信息与私人域名只保留在本机。

## 稳定发布地址

| 客户端 | 用途 | 地址 |
|---|---|---|
| Clash Verge Rev | Windows 按需同步 | `tools/Update-VergeScript.cmd` 读取 `origin/stable` |
| FlClash 0.9.7 | 远程扩展脚本 | `https://raw.githubusercontent.com/liberum57/proxy-rules-hub/stable/dist/clash-verge/Script.js` |
| Shadowrocket | 远程配置 | `https://raw.githubusercontent.com/liberum57/proxy-rules-hub/stable/dist/shadowrocket/rules.conf` |

[稳定版本清单](https://github.com/liberum57/proxy-rules-hub/blob/stable/dist/VERSION.md)列出各端规则第 3 条的 `ver-xxxxxxxx.src-xxxxxxxx.rules.invalid`。这条 REJECT 规则不会主动发起请求。`src` 对应解析后的自定义域名，`ver` 对应产物模板。正常与无节点模式共用标记，还需确认所选节点、连接日志和资源更新时间。

## 日常选择节点

- Verge 与 FlClash 在 Proxies（代理）里展开 `PROXY`，直接选择一个节点即可固定。多节点时保留 **故障转移**（按顺序，每 120 秒按需检查）和 **最低延迟**（300 秒，50 ms 容差）。选中自动组才让它替你换节点。`GLOBAL` 可单独选择，日常保持 Rule（规则）模式。
- 首次导入或原选择失效时，脚本把 `REJECT` 放在首位以避免静默切换出口。若界面显示 REJECT，请手动选择节点。客户端可能恢复上一次保存的选择，切换或刷新后请核对。相同节点名不能保证同一 IP 或物理服务器。
- 机场使用含 `proxies` 的 Clash YAML，或内联 `proxy-providers.inline.payload`。脚本将内联节点合并并去重，只接受支持的协议和有效地址、端口。不接纳二级 HTTP/file provider、控制器、额外入站、TLS 信任配置及节点级转拨、网卡绑定、跳过证书校验等设置。仅提供二级 provider 时改用机场的普通节点订阅。要求自签名证书例外或特殊链式代理的节点可能无法使用。
- 机场与自建配置可以来回切换，节点列表各自独立。FlClash 自建节点请用可绑定脚本的本地 YAML 文件配置，内置 Custom（自定义）配置的生成路径不执行这份扩展脚本。

## Windows 11

1. 保持 Rule（规则）、TUN Mode（虚拟网卡）、Strict Route（严格路由）、IPv6 开启。额外 DNS Override（DNS 覆写）和 System Proxy（系统代理）关闭。全局扩展脚本适用于各配置，单配置的扩展脚本或合并项仍可能二次覆盖，保持空白。
2. 双击 `tools/Update-VergeScript.cmd`。它要求干净的 main 工作树、指定 origin 和已验证的 stable 提交，校验脚本与节点策略后用 Mihomo 做离线语法检查。需 Node.js、Git、GeoIP、GeoSite 和本机内核。自定义内核路径可用 `MIHOMO_BIN`。
3. 更新后在 Profiles（订阅）点击 Reactivate Profile（重新激活订阅），返回命令窗口按 Enter 核验。失败时有备份且文件未被再次改动才自动恢复磁盘副本，恢复后仍需再次激活并核对内核。核对前暂停敏感会话。直接运行 PS1 仅同步文件，便于 AI 按步骤操作。
4. `tools/Rollback-VergeScript.cmd` 默认跳过撤销副本、失败副本、同内容及无标记的旧备份。保留最近 10 份，正式回滚要求文件可追溯到 stable 历史。使用 `Test-VergeScriptSync.ps1 -ReferenceScript <已验证版本文件>` 核对旧版。
5. [AI-TUN-Guard](tools/windows-ai-tun-guard/README.md) 单独安装。同步 JS 不会升级其受保护副本。它按程序路径和本地源地址保护，浏览器及其他程序代发流量不在承诺范围。关闭 TUN 前退出敏感会话。

## Android · FlClash

1. Tools（工具）→ Scripts（脚本）→ 已有脚本菜单 → URL，改为上面的 stable JS 地址，再点 Sync（同步）。首次使用选 Import URL（从 URL 导入）。在 Profiles（配置）→ 对应机场或本地文件 → Extend（扩展）→ Script（脚本）各绑定一次，同一配置刷新沿用绑定。
2. Tools（工具）→ Resources（资源）开启 Auto Update（自动更新），间隔 24 小时，核对 Geo 源。机场节点的自动更新与周期在订阅设置另开。更新依赖应用运行与系统调度。
3. 保持 VPN、IPv6、DNS Hijacking（DNS 劫持）和 Verify TLS certificates（校验 TLS 证书）开。System Proxy（系统代理）、Allow Bypass（允许绕过）、Trust this subscription（信任此订阅）、Append system DNS（追加系统 DNS）关。DNS 覆写页留空。对严格防漏有要求时关闭 Bypass Private Route（绕过私有路由）并重启 VPN，回测局域网功能。按需在系统启用 Always-on VPN（始终开启 VPN）及 Block connections without VPN（阻止未使用 VPN 的连接）。
4. 下载失败与返回空正文有区别。0.9.7 可能将空脚本视为未绑定，保留本地已验证副本。出现标记缺失、异常策略或配置异常时暂停使用并恢复。脚本无法拦截宿主跳过脚本的情况。

## iPhone · Shadowrocket

1. 机场订阅和自建节点只添加在 Home（首页）。Global Routing（全局路由）选 Config（配置）。Config（配置）→ + 下载上面的 stable CONF 并选择 Use Config（使用配置）。配置内置相同 `update-url`，更换节点无需重复导入配置。
2. iOS Settings（设置）→ General（通用）→ Background App Refresh（后台 App 刷新）允许 Shadowrocket。应用 Settings（设置）→ Config（配置）开启 Auto Background Update（自动后台更新），间隔 1 天。服务器订阅和 GeoLite2 数据库分别设置。系统调度可能推迟刷新。
3. Update Config（更新配置）更新主配置和相关远程资源。保留不带 `update-url` 的已验证本地副本。主配置更新覆盖本地编辑，远程列表可独立变化，不能承诺原子回滚。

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

- Push 和 PR 做敏感内容、生成产物、Windows Guard 模拟和真实 Mihomo 测试。main 成功后再次比对三份产物的摘要，必要时回写生成文件，再发布到受保护的 stable。手机只跟踪 stable。发布检查名为 `verified-rules`。
- 每周一新加坡时间 10:17 的巡检检查 8 份规则列表、65 个代表域名、4 个 Geo 文件和 3 个上游仓库。临时网络错误先重试和跨源核对，最后重测客户端原地址。一次降级记警告并保留已有告警，同一资源连续两轮周检异常维护一个去重 Issue。404、无效内容及分流错误仍立即失败。网络告警历史依赖 GitHub 上次周检的注解。
- 故障恢复可在 Actions（工作流）手动运行 main 上的 Build & Audit Proxy Rules。回退发布用新的修复提交或 revert，不强推 stable。
