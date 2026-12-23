# AI-TUN-Guard

通过 Windows 防火墙按程序路径和本地源地址限制 ChatGPT、Codex、Claude、Gemini、Antigravity 的出站连接。ChatGPT 这一项覆盖 OpenAI.Codex、OpenAI.CodexPrimaryRuntime.* 和 OpenAI.ChatGPT* 包。Chrome 和 Edge 不在保护范围内。

## 日常操作

在本目录双击对应文件。除 Status 外，确认 User Account Control（用户账户控制）中的 Windows PowerShell，选择 Yes（是）。等待命令完成后再关闭窗口。

| 操作 | 文件 | 作用 |
| --- | --- | --- |
| 启用、恢复或升级 | `Enable-Guard.cmd` | 安装受保护副本和三个计划任务，补齐并验证出站保护 |
| 查看概览 | `Status-Guard.cmd` | 检查 TUN、规则数量和当前检测到的程序，普通权限可能看不到任务详情 |
| 完整核验 | `Verify-Guard.cmd` | 检查部署副本、权限、任务与实际活动规则 |
| 暂停 | `Disable-Guard.cmd` | 先停同步和提醒，再停本工具的防火墙规则，重启后仍暂停 |
| 卸载 | `Uninstall-Guard.cmd` | 删除本工具的三项任务、规则与安装副本，保留本仓库 |

暂停或卸载前退出敏感软件。只想关闭 TUN 用浏览器直连时保持 Guard 开启。不要同时运行多个管理命令。

## 本地提醒

- AI-TUN-Guard-Sync 在登录、唤醒、商店部署事件及每小时同步。部署后约 1 秒触发，约 45 秒后再请求一次，减少与正在运行的扫描重叠造成的遗漏。先为已发现的新路径补规则，再完整核对过滤条件。
- AI-TUN-Guard-Watch 在后台监听已存在的专属目录，发现新增或改名的可执行文件、目录变化后请求同步。每小时重新注册目录。包括 Codex 的本地运行环境、沙箱和内置插件，Claude Code 数据目录、Gemini 版本目录及 Antigravity 更新器。只读取文件名变化，不执行这些文件。暂停与卸载同时停止监听。
- AI-TUN-Guard-Monitor 每小时及唤醒后检查同步任务和防火墙。没有浏览器进程检查或断线通知。确认防火墙配置关闭、同步任务缺失或禁用、复核发现活动规则缺失时提醒。同步异常或超时先复核，规则正常或无法确认时只记日志。请留意持续无法核验时可能没有弹窗。
- 提醒限已登录且有 Explorer 的配置用户会话。消息显示约 45 秒，依赖 Windows 事件、计划任务和 msg.exe。睡眠、未登录、监控任务自身故障均可能导致错过提醒。消息不能阻断浏览器连接。异常时保持 TUN 开启，先用 Verify 检查，必要时用 Enable 修复。

### 睡眠恢复与诊断

- Windows 记录唤醒事件（Power-Troubleshooter 1）后约 15 秒主动同步，10 分钟后复查。仅当上次同步成功但已超过两小时，且能确认刚刚唤醒时，才暂缓过期提醒 10 分钟。原有防火墙规则持续生效。任务缺失、禁用、已确认的规则缺失和防火墙关闭不享受宽限。
- 同类健康告警成功送达后 15 分钟内重复出现只记日志。同步成功后新的同步失败可立即提醒。
- 管理员 PowerShell 查看最近记录用 `Get-Content "$env:ProgramFiles\AI-TUN-Guard\guard.log" -Tail 30`。仅本机保留最近 500 行，时间为 UTC。记录同步成功、检查状态、失败类别、异常类型和代码位置、提醒与重复抑制，不写入程序路径、网络地址或异常原文。日志不可用时仍尝试提醒。卸载会移除该日志。

## 安装、升级与验证

在当前用户的 64 位 Windows PowerShell (Administrator)（管理员）中，从本目录执行下列命令。先确认仓库脚本来源可信。直接覆盖安装可保留已有防火墙规则。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\AiTunGuard.ps1 -Action enable
if ($LASTEXITCODE -ne 0) { throw 'Guard install failed' }
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\AiTunGuard.ps1 -Action verify
```

- 安装器将脚本和当前用户配置复制到 `%ProgramFiles%\AI-TUN-Guard`。目录及文件仅允许 SYSTEM 和 Administrators 完全控制。安装时若检测到异常权限、所有者或重解析点会停止，请先核查目录。SYSTEM 任务只使用受保护副本，拒绝从仓库直接执行 sync。旧版安装需立即重新执行 enable。
- `verify` 检查安装目录、文件权限、脚本哈希、任务身份和命令、系统防火墙配置及当前扫描到的程序是否有匹配的活动规则。会显示计划任务最近运行结果，并对未找到的应用单独警告。它不模拟断线，也不验证真实网络出口。
- 自动同步在登录、应用部署事件和每小时触发。单次限时 15 分钟，失败每隔 5 分钟重试，最多重试 3 次。优先补齐主程序路径，再处理辅助工具。每次同步都复核 ActiveStore，安装完成时另做一次完整验证。新路径在规则生效前仍有短暂空档。规则条数按可执行文件路径统计，未自动覆盖外部终端、共享解释器、第三方插件、虚拟机或自定义安装位置。扫描不完整时保留已有规则。应用或配置变更后可重新执行 enable 和 verify。
- 默认允许本机回环、Mihomo TUN 和可选 v2rayN TUN 源地址。源地址匹配不校验虚拟网卡身份，也无法约束其他程序或代理内核代发的流量。请避免其他网卡复用这些地址。
- `Status-Guard.cmd` 查看概览，`Disable-Guard.cmd` 暂停，`Uninstall-Guard.cmd` 删除规则、任务和安装副本。卸载前请关闭敏感程序。卸载不会删除仓库文件或安装目录中未知的文件。

## 更新保护

安装、同步、核验、暂停与卸载共享受保护的操作锁。升级前在安装目录保留上一对脚本和配置（.previous），替换失败尝试恢复。规则检查覆盖本地和远端地址、协议、端口、网卡及服务范围。移除旧规则前先验证活动策略中的新保护，验证失败时保留原规则。升级后执行 Verify-Guard.cmd 检查受保护副本和任务。
