# proxy-rules-hub

一份规则管三端：国内直连，海外与 AI 共用一个手选的 `PROXY`。

- Windows（Clash Verge Rev）与 Android（FlClash）共用一份脚本，iPhone（Shadowrocket）使用独立配置。
- 日常只改 `custom.yaml`，`dist/` 由脚本生成。
- 这是公开仓库，只放公共域名。节点、订阅链接、认证信息与私人域名只保留在本机。

**快速跳转：** [换节点](#日常选择节点) · [Windows](#windows-11) · [Android](#android--flclash) · [iPhone](#iphone--shadowrocket) · [改规则](#构建与测试) · [原理与边界](#分流边界)

## 更新地址

| 客户端 | 更新方式 | 地址 |
|---|---|---|
| Clash Verge Rev | 双击脚本，按需同步 | `tools/Update-VergeScript.cmd` |
| FlClash 0.9.7 | 远程扩展脚本 | `https://raw.githubusercontent.com/liberum57/proxy-rules-hub/main/dist/clash-verge/Script.js` |
| Shadowrocket | 远程配置 | `https://raw.githubusercontent.com/liberum57/proxy-rules-hub/main/dist/shadowrocket/rules.conf` |

**确认已更新：** 打开客户端的规则列表，第 3 条 `ver-xxxxxxxx.src-xxxxxxxx.rules.invalid` 应与[版本清单](https://github.com/liberum57/proxy-rules-hub/blob/main/dist/VERSION.md)一致。它只是版本标记，不会发起请求。标记一致不代表节点正常，还需看所选节点和连接日志。

## 日常选择节点

1. 保持 `Rule（规则）` 模式。
2. 在 `Proxies（代理）` 的 `PROXY` 里直接选节点。
3. 换节点或更新订阅后，核对一次实际出口 IP。同名节点也可能换 IP。

- 没有自动切换组，节点离线时手动换。
- 原节点被删除或改名时，默认选中第一个有效节点。
- 没有任何有效节点时，`PROXY` 只显示 `REJECT`，代理流量全部阻断，不会改走直连。
- `GLOBAL` 只在全局模式下使用。

机场订阅要求见[节点与订阅](#节点与订阅)。

## Windows 11

### 首次设置

1. 开启 `Rule（规则）`、`TUN Mode（虚拟网卡）`、`Strict Route（严格路由）`、`IPv6`。
2. 关闭 `DNS Override（DNS 覆写）` 和 `System Proxy（系统代理）`。
3. 单个配置的扩展脚本和合并项保持空白，避免二次覆盖。

需要 Git、Node.js（建议 22 或更新版本）、GeoIP、GeoSite 和本机 Mihomo 内核。内核不在默认位置时用 `MIHOMO_BIN` 指定。

### 更新

1. 双击 `tools/Update-VergeScript.cmd`。
2. 在 `Profiles（订阅）` 点 `Reactivate Profile（重新激活订阅）`。
3. 回到命令窗口按 Enter 核验。核验通过前暂停敏感会话。

工具要求仓库在干净的 `main` 上，并且只安装 CI 已通过的版本。CI 排队、失败或 GitHub 接口不可用时，已安装的脚本保持不变，稍后再试。核验失败时，会在备份存在且文件未被再次改动的前提下恢复旧文件，恢复后仍需重新激活并核验。

### 回滚

1. 双击 `tools/Rollback-VergeScript.cmd`，重新激活订阅。
2. 用 `Test-VergeScriptSync.ps1 -ReferenceScript <已验证版本文件>` 核对旧版。

工具保留最近 10 份备份，只接受能追溯到 `main` 历史的版本。本地验证与回滚不依赖 GitHub 接口。

### 单独核验

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Test-VergeScriptSync.ps1
```

- 只读检查运行中的规则、TUN、DNS 和 Geo 更新设置，并显示有多少节点跳过了证书校验，不输出节点名称和地址。
- Geo 文件超过 96 小时未修改时，会下载公开文件在本机比较，不上传、不覆盖。加 `-Offline` 可跳过联网比较。

### 断线保护

[AI-TUN-Guard](https://github.com/liberum57/AI-TUN-Guard#快速开始) 单独安装，更新本仓库不会升级它。它不保护浏览器和其他程序代发的流量，关闭 TUN 前先退出敏感会话。

## Android · FlClash

只列需要改动的项，其余保持 0.9.7 默认。

1. `Network（网络）→ VPN`
   - 开启 `VPN`、`IPv6`、`DNS Hijacking（DNS 劫持）`。
   - 关闭 `System Proxy（系统代理）`、`Allow Bypass（允许绕过）`。
2. 系统 `Settings（设置）→ Private DNS（私人 DNS）` 设为 `Off（关闭）`。访问敏感站点的 Chrome 关闭 `Use secure DNS（使用安全 DNS）`。
3. `Profiles（配置）→ 顶部盒子图标 Profile resources（配置资源）→ Script（脚本）`，填入上面的脚本地址。
4. 每个新配置长按一次，选 `Extend（扩展）→ Extend script（扩展脚本）` 绑定脚本，出现 `Apply now（立即应用）` 时点它。以后换节点、刷新订阅或改脚本地址都不用重新绑定。
5. `Tools（工具）→ Resources（资源）` 开启 `Auto update（自动更新）`，`Resource update interval（资源更新间隔）` 设为 `24` 小时。机场订阅的更新周期在订阅项另设。

自建节点请用可绑定脚本的本地 YAML 文件。内置的 `Custom（自定义）` 配置不会执行这份脚本。

## iPhone · Shadowrocket

只列需要改动的项，其余保持默认。

1. 机场订阅和自建节点只加在 `Home（首页）`，手动选中一个节点。`Global Routing（全局路由）` 选 `Config（配置）`。
2. `Config（配置）→ +` 下载上面的配置地址，点 `Use Config（使用配置）`。以后点 `Update Config（更新配置）` 可立即同步，换节点无需重导。
3. `Settings（设置）→ Proxy（代理）→ Proxy Type（代理类型）` 设为 `None（无）`，重连一次。
4. iOS `Settings（设置）→ General（通用）→ Background App Refresh（后台 App 刷新）` 允许 Shadowrocket。
5. 应用内 `Settings（设置）→ Config（配置）` 开启 `Auto Background Update（自动后台更新）`，间隔 `1` 天。

## 构建与测试

首次克隆后启用本地钩子，并使用 GitHub noreply 提交身份：

```powershell
git config --local core.hooksPath .githooks
```

### 修改规则

1. 编辑 `custom.yaml`，另起一行写 `  - example.com`。空分类写 `[]`，添加第一个域名时去掉它。
2. 构建并测试：

   ```powershell
   python -W error scripts/build.py
   $env:REQUIRE_MIHOMO_TESTS = '1'
   python -m unittest discover -s tests -v
   python scripts/check_public.py --staged
   ```

3. 推送到 `main`。CI 通过后，电脑运行 `tools/Update-VergeScript.cmd`，手机按各自设置自动更新。

以下情况构建会直接报错：

- 缺失或重复的分类，空域名或超长域名。
- 同一域名出现在多个分类。
- 条目被更高优先级的父域名覆盖，永远不会生效。
- 直连域名会绕过 AI 保护。

### 自动检查

| 时机 | 内容 |
|---|---|
| 提交前 | 扫描凭据、个人邮箱和提交身份 |
| 推送到 `main` 前 | 扫描提交信息，重建并逐字节核对产物，运行含真实 Mihomo 的测试，用实际规则列表核对 iPhone 分流 |
| CI（推送或合并请求） | `build` 重复上述检查，`guard-tests` 检查 Windows 发布流程 |

- 手机直接读取 `main`，不等 CI，所以本地钩子必须启用。
- 路由与 DNS 按[域名样本](tests/service_domains.json)和自定义直连域名核对。iPhone 部分是模拟匹配，不代替真机。
- CI 遇到纯网络故障，重试后只留警告并跳过相应测试，不发失败邮件。校验值不符、文件缺失或分流错误仍会失败。
- `guard-tests` 是沿用的旧名称，供旧版同步工具识别。Guard 自身的测试在独立仓库。

## 节点与订阅

- **支持的格式：** 含 `proxies` 的 Clash YAML，或内联 `proxy-providers.inline.payload`。只提供二级 HTTP 或 file provider 的机场，请改用普通节点订阅。
- **会被清理的内容：** 机场自带的规则、DNS、分组、控制器、额外入站、全局 TLS 信任配置，以及节点级的转拨、网卡绑定、自定义 CA 和私钥。
- **证书校验：** 默认严格校验。节点显式声明 `skip-cert-verify: true` 时保留，以兼容自签名机场。节点带 SHA-256 证书指纹（`fingerprint` 或 `pinSHA256`）时改用指纹校验。网站自身的 HTTPS 校验不受影响。

## 分流边界

- **匹配顺序：** 自定义规则最优先，其次是局域网、AI、国内例外、海外、国内，未知域名走 `PROXY`。
- **阻断而非直连：** Mihomo 的每条 `PROXY` 规则后都有同条件的 `REJECT`，节点不支持 UDP 时不会回落直连。
- **IP 地址：** 国内 IP 与私网直连，其他未匹配的 IPv6 拒绝。
- **DNS：** 只用纯 IP DoH。海外域名经代理解析，国内域名用国内 DoH。Shadowrocket 的 `proxy-dns-server` 用于解析节点地址，`direct-dns-server` 用于直连域名。
- **系统解析例外：** Windows 与 Android 的联网探测和局域网域名使用系统 DNS。
- **管不到的流量：** VPN 排除路由、应用内置 DoH，以及断开 VPN 后的流量。
