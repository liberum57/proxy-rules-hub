# 项目说明（给 AI 助手看的）

本项目是 `proxy-rules-hub`（公开仓库，仅存通用分流规则）：以唯一一份 `custom.yaml` 为源，通过零依赖脚本 `scripts/build.py` 面向 3 个主力客户端生成 2 份配置产物与 1 份版本清单（`dist/`）：

- **Clash Verge Rev（Windows）与 FlClash（Android）**共用 `dist/clash-verge/Script.js`
- **Shadowrocket（iPhone）**使用 `dist/shadowrocket/rules.conf`（内置原生 `update-url`）
- **跨端版本核对清单**：`dist/VERSION.md`

## 常用命令

- 本地构建全部产物并跑完 P0 防泄露、工具与真实 Mihomo 回归测试（改规则或脚本后必跑）：
  ```bash
  python -W error scripts/build.py
  python -m unittest discover -s tests -v
  ```
- Windows 更新 / 回滚 / 核对本机 Clash Verge Rev 全局脚本：
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Sync-VergeScript.ps1
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Sync-VergeScript.ps1 -Action rollback
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Test-VergeScriptSync.ps1
  ```

## 发布与固定出口

- 只保留 `main` 单一分支（不再使用 `stable` 分支）。修改后先在本地运行构建、全量测试（含真实 Mihomo）与隐私扫描，通过后直接推送到 `origin/main`，由 GitHub Actions 自动验证 `build` 与 `guard-tests`，随后同步电脑端。
- 只接收直接列出的节点与内联 payload。机场和自建节点共享规则，按订阅顺序保留手选节点。
- 客户端设置尽量沿用官方默认值（仅改动必要项，保留 FlClash LocalSend 局域网私网绕过）。节点 TLS 兼容机场显式声明的布尔值 `skip-cert-verify` 与 `sni`/`servername`/`pinSHA256` 别名；有显式证书指纹时优先校验指纹并移除 `skip-cert-verify`，未设置 `skip-cert-verify: true` 的节点默认严格校验，同时始终剔除全局 `tls` 与节点级 `ca`/`certificate`/`private-key-path` 等危险项。
- 首次克隆按 [README](README.md#构建与测试) 启用本地钩子。提交前运行 `python scripts/check_public.py --staged`，推送到 `main` 前钩子自动验证待推提交。

## 核心安全与架构红线

- **机场只提供节点**：`Script.js` 完全覆盖订阅中的 `proxy-groups`、`dns`、`rules`、`sniffer`、`tun`（保留 Verge 界面开关），并清理 `hosts`、`rule-providers`、`sub-rules`、`listeners`、`tunnels`、`ebpf`、`routing-mark`、`interface-name`、`ntp`。Shadowrocket 订阅仅在首页提供节点，`rules.conf` 全权控制规则与 DNS。
- **统一策略**：国内直连，海外与未知域名默认走同一个 `PROXY`。核心海外与 AI 域名保留显式保护。Verge / FlClash 的 `PROXY` 只列真实节点，无法恢复选择时默认首个节点，无有效节点时只保留 `REJECT`。`GLOBAL` 是内核全局入口且不含 `DIRECT`。不要恢复自动组或 AI 专用组。
- **直观版本识别**：产物头部带 `rules-version`、`source-version`（`custom.yaml` 共同指纹）与 `active-marker`；运行态规则列表第 3 条固定写入 `DOMAIN,ver-<8hex>.src-<8hex>.rules.invalid,REJECT`（RFC 2606 保留域名，无外连无泄露），方便在三端规则页或 `Test-VergeScriptSync.ps1` 直接核对内核是否已加载最新规则。
- **测试** 使用 `tests/service_domains.json` 和自定义直连域名验证真实 Mihomo 的路由与 DNS，并用实际上游列表模拟 Shadowrocket 的域名分流（本地需设 `SHADOWROCKET_DATA`）。CI 中单纯的网络拉取失败只警告并跳过，不得让运行失败发邮件，也不要恢复定时任务或 Dependabot。工作流组件固定到提交 SHA，在每年 12 月复查时手动更新。更新 CI 中固定的 Mihomo 版本时同步更新 SHA-256。变更工作流文件名或必需任务名时，同步更新 Windows 同步工具及其离线测试。

1. **严禁泄露敏感配置与个人隐私（公开仓库红线）**：**严禁写入任何节点密码、UUID、机场订阅链接、私钥、GitHub PAT、真实个人邮箱或私人/公司内网域名**；提交统一使用 GitHub `noreply` 邮箱（CI 内置凭据与个人邮箱扫描）。未经用户明确确认，不引入第三方中转服务。
2. **单一编辑源原则**：
   - 日常增删直连/代理/屏蔽域名，**只改 `custom.yaml`**，不要手动直接改 `dist/` 下的生成文件。
   - Verge / FlClash 的脚本逻辑在 `scripts/verge-script.template.js` 中修改，`__NAME__` 占位由 `scripts/build.py` 填入。
   - 改动 `custom.yaml`、`scripts/build.py` 或模板后，必须重新运行 `python -W error scripts/build.py` 同步生成 `dist/`，并通过全部回归测试（CI 强制检查 `dist/` 与源码一致）。
3. **DNS 与 IPv6 分流约束**：
   - 全端坚持纯 IP 加密 DoH（`223.5.5.5` / `1.12.12.12` / `1.1.1.1` / `8.8.8.8`），禁止引入需要域名引导解析的 DoH 域名导致死锁或泄露。
   - 保持 `custom.yaml` 优先级最高（`reject > proxy > direct` 且位于 `@cn` 之前）。
   - 保持 IPv6 防泄露顺序：放行局域网（`::1/128`、`fe80::/10`、`fc00::/7`、`ff00::/8`）与国内 `GEOIP,CN` 后，精准阻断剩余海外 `::/0` IPv6。
   - Shadowrocket 的 IP / GEOIP 规则必须保留 `,no-resolve`，且保留 `[General]` 内的 `update-url`。Mihomo 的 `GEOIP,CN,DIRECT` 同样使用 `no-resolve`。
4. **上游与兼容性约束**：
   - 上游规则源统一走活跃维护仓库并通过 `scripts/build.py` 顶部的 `JSDELIVR_HOST` 单源常量管理，禁止重新引入已归档停更的上游（如 `blackmatrix7/ios_rule_script`）。
   - 保持零第三方依赖与 LF 换行符规范（遵守 `.gitattributes`）。Windows 断线保护源码和测试已迁至 [AI-TUN-Guard](https://github.com/liberum57/AI-TUN-Guard)。保留原有 guard-tests 作业名供旧版同步工具核验，在本仓库仅运行 Windows 分流发布检查。
