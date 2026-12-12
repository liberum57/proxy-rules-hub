# 项目说明（给 AI 助手看的）

本项目是 `proxy-rules-hub`（私有仓库）：以唯一一份 `custom.yaml` 为源，通过零依赖脚本 `scripts/build.py` 生成 7 大代理生态共 9 份规则产物（`dist/`），覆盖 Clash Verge Rev / Mihomo、v2rayN / v2rayNG、sing-box 1.12+/1.14+、Shadowrocket、Surge 与 Loon。

## 常用命令

- 本地构建全部产物并跑完 P0 防泄露回归测试（改规则或脚本后必跑）：
  ```bash
  python -W error scripts/build.py
  python -m unittest discover -s tests -v
  ```

## 核心安全与架构红线

- 统一策略：国内直连，海外与未知域名默认走同一个 PROXY。核心海外域名保留显式保护。Verge / FlClash 提供 PROXY 与多节点时的故障转移、最低延迟。默认故障转移，按订阅原顺序主备切换。GLOBAL 是内核全局入口。不要恢复 AI 专用组。
- `tests/service_domains.json` 用于 Mihomo 路由、DNS 和苹果端公开列表巡检。CI 同时用真实 sing-box、Xray 校验合成配置。更新 GitHub Actions 中的固定测试版本时同步更新 SHA-256。

1. **严禁泄露敏感配置**：本仓虽为私有，但**严禁写入任何节点密码、UUID、机场订阅链接、私钥或 PAT**。
2. **单一编辑源原则**：
   - 日常增删直连/代理/屏蔽域名，**只改 `custom.yaml`**，不要手动直接改 `dist/` 下的生成文件。
   - 改动 `custom.yaml` 或 `scripts/build.py` 后，必须重新运行 `python -W error scripts/build.py` 同步生成 `dist/`，并通过全部回归测试（PR CI 会强制检查 `dist/` 与源码一致）。
3. **DNS 与 IPv6 分流约束**：
   - 全端坚持纯 IP 加密 DoH（`223.5.5.5` / `1.12.12.12` / `1.1.1.1` / `8.8.8.8`），禁止引入需要域名引导解析的 DoH 域名导致死锁或泄露。
   - 保持 `custom.yaml` 优先级最高（`reject > proxy > direct` 且位于 `@cn` 之前）。
   - 保持 IPv6 防泄露顺序：放行局域网（`::1/128`、`fe80::/10`、`fc00::/7`、`ff00::/8`）与国内 `GEOIP,CN` 后，精准阻断剩余海外 `::/0` IPv6。
   - Shadowrocket 的 IP / GEOIP 规则必须保留 `,no-resolve`。Mihomo 的 `GEOIP,CN,DIRECT` 同样使用 `no-resolve`，避免未知域名主动解析后按国内 IP 直连。
4. **上游与兼容性约束**：
   - 上游规则源统一走活跃维护仓库并通过 `scripts/build.py` 顶部的 `JSDELIVR_HOST` 单源常量管理，禁止重新引入已归档停更的上游（如 `blackmatrix7/ios_rule_script`）。
   - v2rayN `dns-singbox.json` 必须遵守 `Rule4Sbox` 强类型（数值 `query_type: [65, 64]` 与数组 `rule_set`）；`routing.json` 禁止引入 `0-65535` 端口规则破坏 `geoip:cn`。
   - 保持零第三方依赖与 LF 换行符规范（遵守 `.gitattributes`）。
