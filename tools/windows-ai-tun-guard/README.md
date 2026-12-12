# AI-TUN-Guard

通过 Windows 防火墙按程序路径和本地源地址限制 ChatGPT、Codex、Claude、Gemini、Antigravity 的出站连接。ChatGPT 这一项覆盖 OpenAI.Codex、OpenAI.CodexPrimaryRuntime.* 和 OpenAI.ChatGPT* 包。Chrome 和 Edge 不在保护范围内。

## 安装、升级与验证

在当前用户的 64 位 Windows PowerShell (Administrator)（管理员）中，从本目录执行下列命令。先确认仓库脚本来源可信。直接覆盖安装可保留已有防火墙规则。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\AiTunGuard.ps1 -Action enable
if ($LASTEXITCODE -ne 0) { throw 'Guard install failed' }
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\AiTunGuard.ps1 -Action verify
```

- 安装器将脚本和当前用户配置复制到 `%ProgramFiles%\AI-TUN-Guard`。目录及文件仅允许 SYSTEM 和 Administrators 完全控制。安装时若检测到异常权限、所有者或重解析点会停止，请先核查目录。SYSTEM 任务只使用受保护副本，拒绝从仓库直接执行 sync。旧版安装需立即重新执行 enable。
- `verify` 检查安装目录、文件权限、脚本哈希、任务身份和命令、系统防火墙配置及当前扫描到的程序是否有匹配的活动规则。会显示计划任务最近运行结果，并对未找到的应用单独警告。它不模拟断线，也不验证真实网络出口。
- 自动同步在登录、应用部署事件和每小时触发。单次限时 15 分钟，失败每隔 5 分钟重试，最多重试 3 次。优先补齐主程序路径，再处理辅助工具。规则有变更时自动复核 ActiveStore，安装完成时另做一次完整验证。新安装路径在同步成功前可能尚未受保护。扫描不完整时保留已有规则。应用或配置变更后可重新执行 enable 和 verify。
- 默认允许本机回环、Mihomo TUN 和可选 v2rayN TUN 源地址。源地址匹配不校验虚拟网卡身份，也无法约束其他程序或代理内核代发的流量。请避免其他网卡复用这些地址。
- `Status-Guard.cmd` 查看概览，`Disable-Guard.cmd` 暂停，`Uninstall-Guard.cmd` 删除规则、任务和安装副本。卸载前请关闭敏感程序。卸载不会删除仓库文件或安装目录中未知的文件。
