# 当前规则版本清单

由 `scripts/build.py` 自动生成。用于核对 Windows（Clash Verge Rev）、Android（FlClash）与 iPhone（Shadowrocket）是否已更新并实际生效。

- **共同规则源指纹（`source-version`）**：`6fc0ed6d`（来自 `custom.yaml`：直连 8 / 代理 9 / 屏蔽 0）

| 客户端 | 产物文件 | `rules-version` | 运行态生效标记（客户端规则列表第 3 条） |
| --- | --- | --- | --- |
| Clash Verge Rev / FlClash | `dist/clash-verge/Script.js` | `86499d9240e6` | `DOMAIN,ver-86499d92.src-6fc0ed6d.rules.invalid,REJECT` |
| Shadowrocket | `dist/shadowrocket/rules.conf` | `38e9d34c7164` | `DOMAIN,ver-38e9d34c.src-6fc0ed6d.rules.invalid,REJECT` |

## 如何一眼确认已更新并生效

1. **核对共同规则源**：三端运行态生效标记中的 `src-xxxxxxxx` 一致，说明 `custom.yaml` 个人分流完全同步。
2. **核对各端产物版本**：对比该端生效标记中的 `ver-xxxxxxxx`（即上表 `rules-version` 前 8 位），确认客户端内核已经重新加载而不是仅保存在磁盘。
3. **Windows 快捷核对**：运行 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Test-VergeScriptSync.ps1`，同时比对仓库、本机全局脚本与运行中 Mihomo 内核的生效标记。
