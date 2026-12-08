# AI-TUN-Guard（Windows 4 大 AI 桌面软件单程序 TUN 防直连锁）

仅使用 **Windows 原生防火墙（WFP）+ 任务计划程序**，**0 常驻后台进程、0 第三方驱动、0 注册表修改**，随时一键彻底卸载零残留。

## 保护范围（默认启用）
1. **ChatGPT**（微软商店 `OpenAI.Codex` 包内全部 `.exe`）
2. **Claude**（微软商店 `Claude` 包及本地缓存插件全部 `.exe`）
3. **Gemini**（`AppData\Local\Google\Gemini\` 含版本目录 `app-*` 全部 `.exe`）
4. **Antigravity**（`AppData\Local\Programs\Antigravity\` 含 `Antigravity.exe` 与 `language_server.exe`）

## 核心原理与长期自动追更
- **0 毫秒内核级防直连**：仅放行 Clash Verge Rev TUN（`198.18.0.0/30`）、v2rayN TUN（`172.18.0.0/30`、`172.19.0.0/30`）、IPv6 TUN（`fdfe:dcba:9876::/126`）及本机回环（`127.0.0.0/8`、`::1`）；一旦 TUN 关闭，任何物理网卡（Wi-Fi / 网线 / 手机热点 / 公网 IPv6）连接在 0 毫秒直接返回 `WSAEACCES / ERR_NETWORK_ACCESS_DENIED`。
- **零空窗原子差量同步**：仅在检测到软件更新出新版本路径时，**先加新规则、再删旧规则**（升级同步瞬间也无任何直连空窗）；无变化时快速退出，零防火墙写入负担。
- **三重自动追更触发（单任务 `AI-TUN-Guard-Sync`）**：
  1. `AtLogOn`：每次开机登录自动校验；
  2. `MSIX Event ID 400`：ChatGPT / Claude 微软商店更新完成 2 秒内实时同步；
  3. `每 1 小时静默差量巡检`：覆盖 Gemini（Squirrel `app-x.y.z`）等非商店软件不重启期间的后台静默更新。
- **零硬编码个人路径**：`config.json` 中 `user_profile` 留空，双击 `Enable-Guard.cmd` 时自动识别当前 Windows 用户目录并绑定至本机计划任务，换电脑 `git clone` 即可直接复用。

## 一键操作（双击运行）
- **`Enable-Guard.cmd`**：开启/更新防直连锁 + 注册自动追更任务（只需运行 1 次，重启永久生效）
- **`Disable-Guard.cmd`**：临时暂停（同时禁用防火墙规则与计划任务，重启也不会自动恢复）
- **`Status-Guard.cmd`**：查看当前保护状态、TUN 状态与全部受保护 `.exe` 列表
- **`Uninstall-Guard.cmd`**：彻底卸载，删除全部 `AI-TUN-Guard` 防火墙规则与 `AI-TUN-Guard-Sync` 计划任务，100% 零残留
