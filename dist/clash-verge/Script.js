// Clash Verge Rev / Mihomo Party / FlClash 全局扩展脚本（一劳永逸 · 0 DNS 泄露 · 自动进化 · 全节点自适应）
// 由 proxy-rules-hub/scripts/build.py 自动生成，请勿直接手改，需调整自定义域名请修改 custom.yaml
// 兼容：单节点 VPS / 多节点 VPS（如 hy2+reality）/ 多地区机场 / proxy-providers 订阅

const INFO_NODE_PATTERN =
  "剩余流量|流量剩余|已用流量|重置流量|流量重置|套餐流量|剩余|到期|过期|套餐|官网|网址|重置剩余|更新订阅|请更新|订阅|公告|通知|维护|群组|频道|客服|邀请|返利|失联|expire|traffic\\s*reset|reset\\s*in";
const INFO_NODE_REGEX = new RegExp(INFO_NODE_PATTERN, "i");

// OpenAI / Claude / Gemini / Meta Muse 等主流 AI 封锁地区（港澳俄中白俄伊朗朝鲜）
// 1) 易与英文单词混淆的二/三字码（MO/RU/LED/BY/IR/KP）严格仅匹配大写；SHA 排除 SHA256/SHA512；移除 CAN 防止误杀加拿大节点
const AI_BLOCKED_STRICT_PATTERN =
  "香港|澳门|俄罗斯|中国|回国|北京|上海|深圳|广州|成都|白俄|伊朗|朝鲜|🇭🇰|🇲🇴|🇷🇺|🇨🇳|🇧🇾|🇮🇷|🇰🇵|(?:^|[^A-Za-z])(?:MO|RU|LED|BY|IR|KP)(?:[^A-Za-z]|$)|(?:^|[^A-Za-z])SHA(?:[^A-Za-z0-9]|0[0-9]|$)";
// 2) 无英文歧义的英文地名、机场三字码、运营商码与 CN（排除 CN2 优质线路）不区分大小写，防止 hk-01 / hkg-01 / cn-01 等小写节点漏网
const AI_BLOCKED_EN_PATTERN =
  "hong\\s*kong|macau|macao|russia|moscow|beijing|shanghai|shenzhen|guangzhou|china|belarus|iran|north\\s*korea|(?:^|[^A-Za-z])(?:hk|hkg|hkt|hkbn|mfm|mow|svo|pek|pkx|pvg|szx|ctu)(?:[^A-Za-z]|$)|(?:^|[^A-Za-z])cn(?:[^A-Za-z2]|$)";
const AI_BLOCKED_REGION_STRICT = new RegExp(AI_BLOCKED_STRICT_PATTERN);
const AI_BLOCKED_REGION_EN = new RegExp(AI_BLOCKED_EN_PATTERN, "i");

// 给 proxy-providers 策略组使用的 Mihomo Go RE2 exclude-filter（严格大写段用 (?-i:...)，防误杀 "by"/"led" 等小写词）
const PROVIDER_INFO_EXCLUDE = "(?i:" + INFO_NODE_PATTERN + ")";
const PROVIDER_AI_EXCLUDE =
  "(?i:" + INFO_NODE_PATTERN + "|" + AI_BLOCKED_EN_PATTERN + ")|(?-i:" + AI_BLOCKED_STRICT_PATTERN + ")";
const PROVIDER_EXCLUDE_TYPE = "Direct|Reject|RejectDrop|Compatible|Pass|PassRule";

const CN_DOH = [
  "https://223.5.5.5/dns-query#DIRECT",
  "https://1.12.12.12/dns-query#DIRECT",
];

const OVERSEAS_DOH = [
  "https://1.1.1.1/dns-query#PROXY",
  "https://8.8.8.8/dns-query#PROXY",
];

const TEST_URL = "https://www.gstatic.com/generate_204";

function isAiBlockedRegion(name) {
  return AI_BLOCKED_REGION_STRICT.test(name) || AI_BLOCKED_REGION_EN.test(name);
}

function isDirectOrBuiltinProxy(p) {
  if (!p || !p.name) return true;
  const nameUpper = String(p.name).trim().toUpperCase();
  if (
    nameUpper === "DIRECT" ||
    nameUpper === "REJECT" ||
    nameUpper === "REJECT-DROP" ||
    nameUpper === "COMPATIBLE" ||
    nameUpper === "PASS" ||
    nameUpper === "PASS-RULE" ||
    nameUpper === "GLOBAL"
  ) {
    return true;
  }
  const t = typeof p.type === "string" ? p.type.trim().toLowerCase() : "";
  return t === "direct" || t === "reject" || t === "compatible" || t === "pass";
}

function ensureDirectTag(server) {
  if (typeof server !== "string") return server;
  const s = server.trim();
  if (!s) return s;
  // Mihomo 特殊协议/关键字禁止拼接 #DIRECT（否则 system 会被解析成 udp://system:53，dhcp://system 会当成网卡名报错）
  if (/^(?:system(?::\/\/)?|dhcp:\/\/|rcode:\/\/|ts:\/\/|tailscale:\/\/|et:\/\/|easytier:\/\/)/i.test(s)) {
    return s;
  }
  const hashIdx = s.indexOf("#");
  let base = hashIdx === -1 ? s : s.slice(0, hashIdx);
  const frag = hashIdx === -1 ? "" : s.slice(hashIdx + 1);
  // 区分裸 IPv6（含 >= 2 个冒号）与 ipv4:port / host:port（仅 1 个冒号），防止误破坏 223.5.5.5:53
  if (base.indexOf("://") === -1) {
    if (base.charAt(0) === "[") {
      base = "udp://" + base;
    } else if ((base.match(/:/g) || []).length >= 2) {
      base = "udp://[" + base + "]";
    }
  }
  // 保留 #h3=true / #ecs=... 等键值参数，但将任何原订阅代理组名（如 #PROXY）强制覆写为 #DIRECT 防引导死循环
  const params = [];
  if (frag) {
    const parts = frag.split("&");
    for (let i = 0; i < parts.length; i++) {
      if (parts[i].indexOf("=") !== -1) {
        params.push(parts[i]);
      }
    }
  }
  return base + "#DIRECT" + (params.length > 0 ? "&" + params.join("&") : "");
}

function extractHostFromUrl(urlStr) {
  if (typeof urlStr !== "string") return null;
  const m = urlStr.trim().match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/(?:\[([^\]]+)\]|([^\/:?#]+))/);
  const host = m ? (m[1] || m[2]) : null;
  return host ? host.toLowerCase() : null;
}

function uniqueList(arr) {
  const seen = {};
  const out = [];
  for (let i = 0; i < arr.length; i++) {
    const item = arr[i];
    if (item && !seen[item]) {
      seen[item] = true;
      out.push(item);
    }
  }
  return out;
}

function policyKeyMatchesProxyServer(policyKey, serverHostList) {
  if (!policyKey || /^(geosite|rule-set):/i.test(policyKey.trim())) return false;
  const tokens = policyKey.split(",");
  for (let i = 0; i < tokens.length; i++) {
    const clean = tokens[i].trim().toLowerCase().replace(/^(\+\.|\*\.|\.)+/, "");
    if (!clean) continue;
    for (let j = 0; j < serverHostList.length; j++) {
      const h = serverHostList[j];
      if (h === clean || h.endsWith("." + clean)) {
        return true;
      }
    }
  }
  return false;
}

function main(config, profileName) {
  if (!config || typeof config !== "object") return config;

  // 1. 提取真实有效节点（兼容 proxies 与 proxy-providers）
  const allProxies = Array.isArray(config.proxies) ? config.proxies : [];
  const providerNames =
    config["proxy-providers"] && typeof config["proxy-providers"] === "object"
      ? Object.keys(config["proxy-providers"])
      : [];

  let realProxyNames = allProxies
    .filter(function (p) {
      return !isDirectOrBuiltinProxy(p) && !INFO_NODE_REGEX.test(p.name);
    })
    .map(function (p) {
      return p.name;
    });

  // 安全兜底：如果极端情况下所有真实代理节点都被信息正则过滤掉，则保留全部非直连/非内置代理节点
  if (realProxyNames.length === 0 && allProxies.length > 0) {
    realProxyNames = allProxies
      .filter(function (p) {
        return !isDirectOrBuiltinProxy(p);
      })
      .map(function (p) {
        return p.name;
      });
  }

  // 若既无 proxies 又无 proxy-providers，原样返回防止报错
  if (realProxyNames.length === 0 && providerNames.length === 0) {
    return config;
  }

  // 2. 自适应构建极简策略组（1 节点 / 2+ 自建节点 / 多地区含港俄机场 / proxy-providers 订阅）
  const proxyGroups = [];
  const hasProviders = providerNames.length > 0;
  const hasMultipleNodes = realProxyNames.length > 1 || hasProviders;

  const hasBlockedAiNode = realProxyNames.some(function (n) {
    return isAiBlockedRegion(n);
  });
  const aiSafeNames = realProxyNames.filter(function (n) {
    return !isAiBlockedRegion(n);
  });
  // 含港俄节点的机场 或 proxy-providers 订阅，自动生成「AI 专用」组隔离封锁地区
  const needDedicatedAiGroup = (hasBlockedAiNode && aiSafeNames.length > 0) || hasProviders;
  const aiRuleTarget = needDedicatedAiGroup ? "AI 专用" : "PROXY";

  // 主入口策略组：固定命名为 PROXY（与 DNS #PROXY 完全对齐，换任何节点永不失效；不含 DIRECT 防误触直连）
  const mainGroupProxies = [];
  if (hasMultipleNodes) {
    mainGroupProxies.push("故障转移");
    mainGroupProxies.push("最低延迟");
  }
  for (let i = 0; i < realProxyNames.length; i++) {
    mainGroupProxies.push(realProxyNames[i]);
  }

  const mainGroup = {
    name: "PROXY",
    type: "select",
    proxies: mainGroupProxies,
    "empty-fallback": "REJECT",
  };
  if (hasProviders) {
    mainGroup.use = providerNames;
    mainGroup["exclude-filter"] = PROVIDER_INFO_EXCLUDE;
    mainGroup["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
  }
  proxyGroups.push(mainGroup);

  // 多地区含港俄节点的机场 / proxy-providers：自动生成精简「AI 专用」组（排除封锁地区与假节点）
  if (needDedicatedAiGroup) {
    const aiGroup = {
      name: "AI 专用",
      type: "select",
      "empty-fallback": "REJECT",
    };
    // 仅有内联 AI 可用节点时写入 proxies（避免纯 proxy-providers 场景下把 "PROXY" 置顶导致首次默认选中港俄节点）
    if (aiSafeNames.length > 0) {
      aiGroup.proxies = aiSafeNames.concat(["PROXY"]);
    }
    if (hasProviders) {
      aiGroup.use = providerNames;
      aiGroup["exclude-filter"] = PROVIDER_AI_EXCLUDE;
      aiGroup["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
    } else if (!aiGroup.proxies) {
      aiGroup.proxies = ["PROXY"];
    }
    proxyGroups.push(aiGroup);
  }

  // 多节点配置：自动生成故障转移 + 最低延迟测速（统一 empty-fallback: REJECT 防空载回落 COMPATIBLE/DIRECT）
  if (hasMultipleNodes) {
    const fallbackGroup = {
      name: "故障转移",
      type: "fallback",
      url: TEST_URL,
      interval: 120,
      lazy: true,
      "empty-fallback": "REJECT",
    };
    const urlTestGroup = {
      name: "最低延迟",
      type: "url-test",
      url: TEST_URL,
      interval: 300,
      tolerance: 50,
      lazy: true,
      "empty-fallback": "REJECT",
    };
    if (realProxyNames.length > 0) {
      fallbackGroup.proxies = realProxyNames.slice();
      urlTestGroup.proxies = realProxyNames.slice();
    }
    if (hasProviders) {
      fallbackGroup.use = providerNames;
      fallbackGroup["exclude-filter"] = PROVIDER_INFO_EXCLUDE;
      fallbackGroup["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
      urlTestGroup.use = providerNames;
      urlTestGroup["exclude-filter"] = PROVIDER_INFO_EXCLUDE;
      urlTestGroup["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
    }
    proxyGroups.push(fallbackGroup);
    proxyGroups.push(urlTestGroup);
  }

  // 显式定义 GLOBAL 策略组（位于所有自定义组之后）：
  // 1) 将 PROXY 置顶且不含 DIRECT，解决切到 Global（全局）模式时 Mihomo 默认把 DIRECT 排第一导致全局直连的问题；
  // 2) 按顺序列出全部自定义策略组与真实节点/provider，确保 Clash Verge Rev / MetaCubeXD 等面板完整展示且排序稳定。
  const globalGroupProxies = proxyGroups.map(function (g) {
    return g.name;
  });
  for (let i = 0; i < realProxyNames.length; i++) {
    globalGroupProxies.push(realProxyNames[i]);
  }
  const globalGroup = {
    name: "GLOBAL",
    type: "select",
    proxies: uniqueList(globalGroupProxies),
    "empty-fallback": "REJECT",
  };
  if (hasProviders) {
    globalGroup.use = providerNames;
    globalGroup["exclude-filter"] = PROVIDER_INFO_EXCLUDE;
    globalGroup["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
  }
  proxyGroups.push(globalGroup);

  config["proxy-groups"] = proxyGroups;

  // 3. 基础内核性能与 Geo 数据库「每日自动更新进化」
  //    全局 ipv6: true 配合 dns.ipv6: false + tun.inet6-address + IP-CIDR6,::/0,REJECT 实现 TUN 内 IPv6 闭环黑洞，防双栈旁路泄露
  config["mode"] = "rule";
  config["ipv6"] = true;
  config["unified-delay"] = true;
  config["tcp-concurrent"] = true;
  config["find-process-mode"] = "strict";
  config["keep-alive-idle"] = 60;
  config["keep-alive-interval"] = 15;
  config["geodata-mode"] = true;
  config["geo-auto-update"] = true;
  config["geo-update-interval"] = 24;
  config["geox-url"] = {
    geoip: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat",
    geosite: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat",
    mmdb: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb",
    asn: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb",
  };
  config["profile"] = {
    "store-selected": true,
    "store-fake-ip": true,
  };

  // 4. 域名嗅探（兜底直连 IP / 应用内置 DoH 场景；跳过米家、Apple Push、Git SSH 443）
  config["sniffer"] = {
    enable: true,
    "force-dns-mapping": true,
    "parse-pure-ip": true,
    "override-destination": true,
    sniff: {
      HTTP: { ports: [80, "8080-8880"] },
      TLS: { ports: [443, 8443] },
      QUIC: { ports: [443, 8443] },
    },
    "skip-domain": ["+.io.mi.com", "dlg.io.mi.com", "+.push.apple.com", "ssh.github.com"],
  };

  // 5. TUN 优化参数（含 IPv6 闭环接管；基于 origTun 合并以保留客户端接管字段如 Clash Verge Rev 的 dns-mode；
  //    非接管客户端自动放行 Tailscale CGNAT/IPv6 网段并合并原排除列表；Clash Verge Rev 2.5+ 接管模式交回应用设置避免字段丢弃警告；
  //    不硬编码 device（防止 macOS 非 utun* 报错）与 mtu（防止 PPPoE/WireGuard 分片））
  const origTun = config.tun && typeof config.tun === "object" ? config.tun : {};
  const isVergeManagedTun =
    Object.prototype.hasOwnProperty.call(origTun, "dns-mode") &&
    Object.prototype.hasOwnProperty.call(origTun, "route-exclude-address");
  const origRouteExclude = Array.isArray(origTun["route-exclude-address"])
    ? origTun["route-exclude-address"]
    : [];
  const tunConfig = {};
  const origTunKeys = Object.keys(origTun);
  for (let i = 0; i < origTunKeys.length; i++) {
    tunConfig[origTunKeys[i]] = origTun[origTunKeys[i]];
  }
  tunConfig.stack = "mixed";
  tunConfig["inet4-address"] = ["198.18.0.1/30"];
  tunConfig["inet6-address"] = ["fdfe:dcba:9876::1/126"];
  tunConfig["auto-route"] = true;
  tunConfig["auto-detect-interface"] = true;
  tunConfig["strict-route"] = true;
  tunConfig["endpoint-independent-nat"] = true;
  tunConfig["dns-hijack"] = ["any:53", "tcp://any:53"];
  if (!isVergeManagedTun) {
    tunConfig["route-exclude-address"] = uniqueList(
      ["100.64.0.0/10", "fd7a:115c:a1e0::/48"].concat(origRouteExclude)
    );
  }
  if (typeof tunConfig.device === "string" && !tunConfig.device.trim()) {
    delete tunConfig.device;
  }
  if (typeof tunConfig.mtu === "number" && tunConfig.mtu <= 0) {
    delete tunConfig.mtu;
  }
  config["tun"] = tunConfig;

  // 6. 零泄漏 DNS 体系（严格写入 proxy-server-nameserver-policy 兼容机场私有节点解析 + 按需保留节点专用 hosts）
  const origDns = config.dns && typeof config.dns === "object" ? config.dns : {};
  const origProxyDns = Array.isArray(origDns["proxy-server-nameserver"])
    ? origDns["proxy-server-nameserver"].map(ensureDirectTag)
    : [];
  const mergedProxyServerDns = uniqueList(origProxyDns.concat(CN_DOH));

  // 收集所有代理节点及 proxy-providers 自身的域名
  const proxyServerHosts = {};
  for (let i = 0; i < allProxies.length; i++) {
    if (allProxies[i] && typeof allProxies[i].server === "string") {
      proxyServerHosts[allProxies[i].server.toLowerCase()] = true;
    }
  }
  if (hasProviders) {
    for (let i = 0; i < providerNames.length; i++) {
      const prov = config["proxy-providers"][providerNames[i]];
      if (prov && typeof prov.url === "string") {
        const ph = extractHostFromUrl(prov.url);
        if (ph) proxyServerHosts[ph] = true;
      }
    }
  }
  const serverHostList = Object.keys(proxyServerHosts);

  // 6a. 提取原订阅针对「代理节点自身域名」的定制解析，并正确写入 proxy-server-nameserver-policy
  //     对纯 proxy-providers 订阅，无条件保留原 proxy-server-nameserver-policy 条目（节点在远程拉取前不可见）
  const proxyServerPolicy = {};
  const origPsPolicy = origDns["proxy-server-nameserver-policy"];
  if (origPsPolicy && typeof origPsPolicy === "object") {
    const psKeys = Object.keys(origPsPolicy);
    for (let i = 0; i < psKeys.length; i++) {
      const k = psKeys[i];
      if (!hasProviders && !policyKeyMatchesProxyServer(k, serverHostList)) continue;
      const val = origPsPolicy[k];
      if (Array.isArray(val)) {
        proxyServerPolicy[k] = val.map(ensureDirectTag);
      } else if (typeof val === "string") {
        proxyServerPolicy[k] = ensureDirectTag(val);
      }
    }
  }
  const origNsPolicy = origDns["nameserver-policy"];
  if (origNsPolicy && typeof origNsPolicy === "object") {
    const nsKeys = Object.keys(origNsPolicy);
    for (let i = 0; i < nsKeys.length; i++) {
      const k = nsKeys[i];
      if (proxyServerPolicy[k]) continue;
      if (!policyKeyMatchesProxyServer(k, serverHostList)) continue;
      const val = origNsPolicy[k];
      if (Array.isArray(val)) {
        proxyServerPolicy[k] = val.map(ensureDirectTag);
      } else if (typeof val === "string") {
        proxyServerPolicy[k] = ensureDirectTag(val);
      }
    }
  }

  // 6b. 仅保留原订阅 hosts 中命中代理节点 server 的条目（防止删掉机场内部未注册节点域名，同时清理脏静态 hosts）
  const keptHosts = {};
  let hasKeptHosts = false;
  if (config.hosts && typeof config.hosts === "object") {
    const hostKeys = Object.keys(config.hosts);
    for (let i = 0; i < hostKeys.length; i++) {
      const hk = hostKeys[i];
      if (policyKeyMatchesProxyServer(hk, serverHostList)) {
        keptHosts[hk] = config.hosts[hk];
        hasKeptHosts = true;
      }
    }
  }
  if (hasKeptHosts) {
    config["hosts"] = keptHosts;
  } else {
    delete config["hosts"];
  }

  // 6c. 构建 nameserver-policy（现代 Mihomo 使用 OrderedMap 严格按写入顺序匹配；geosite: 键绝不与 +. 混写）
  const nameserverPolicy = {};
  // [1] 局域网 / Tailscale / Captive Wi-Fi 门户探测 -> 本地系统 DHCP DNS（仅此纯内网/门户集合，0 海外泄露）
  nameserverPolicy["geosite:private"] = ["system"];
  nameserverPolicy["+.captive.apple.com,+.connectivitycheck.platform.hicloud.com,+.msftconnecttest.com,+.msftncsi.com"] = ["system"];
  // [2] 用户自定义代理域名 -> 代理加密 DoH (#PROXY)，高于 @cn
  nameserverPolicy["+.ms,+.steamusercontent.com,+.guzzoni.apple.com,+.configuration.ls.apple.com,+.webpubsub.azure.com"] = OVERSEAS_DOH.slice();
  // [2b] 用户自定义普通直连域名 + 海外大厂国内 CDN -> 国内纯 IP 加密 DoH (#DIRECT)
  nameserverPolicy["+.nexusedgeio.com,+.bytevcloudapi.com,+.bytevcloudvod.com,+.byteicdn.com"] = CN_DOH.slice();
  nameserverPolicy["geosite:category-games@cn,microsoft@cn,apple@cn"] = CN_DOH.slice();
  // [4] 海外 AI / GFW / 非中国域名 -> 代理加密 DoH (#PROXY)，先于 geosite:cn
  nameserverPolicy["geosite:category-ai-!cn,gfw,geolocation-!cn"] = OVERSEAS_DOH.slice();
  // [5] 其余国内域名 -> 国内纯 IP 加密 DoH (#DIRECT)
  nameserverPolicy["geosite:cn"] = CN_DOH.slice();

  const dnsConfig = {
    enable: true,
    ipv6: false,
    "use-hosts": hasKeptHosts,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "fake-ip-filter-mode": "blacklist",
    "fake-ip-filter": [
      "geosite:private",
      "+.lan",
      "+.local",
      "+.arpa",
      "time.*.com",
      "time.*.gov",
      "time.*.edu.cn",
      "time.*.apple.com",
      "time-ios.apple.com",
      "ntp.*.com",
      "+.pool.ntp.org",
      "stun.*.*",
      "stun.*.*.*",
      "+.stun.*.*",
      "+.stun.*.*.*",
      "+.stun.*.*.*.*",
      "localhost.ptlogin2.qq.com",
      "localhost.sec.qq.com",
      "localhost.weixin.qq.com",
      "localhost.work.weixin.qq.com",
      "+.srv.nintendo.net",
      "+.stun.playstation.net",
      "xbox.*.microsoft.com",
      "xnotify.xboxlive.com",
      "+.mcdn.bilivideo.cn",
      "+.captive.apple.com",
      "+.connectivitycheck.platform.hicloud.com",
      "+.msftconnecttest.com",
      "+.msftncsi.com",
      "+.nexusedgeio.com",
      "+.bytevcloudapi.com",
      "+.bytevcloudvod.com",
      "+.byteicdn.com",
    ],
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "respect-rules": true,
    "proxy-server-nameserver": mergedProxyServerDns,
    "direct-nameserver": CN_DOH.slice(),
    "direct-nameserver-follow-policy": true,
    nameserver: OVERSEAS_DOH.slice(),
    "nameserver-policy": nameserverPolicy,
  };
  if (Object.keys(proxyServerPolicy).length > 0) {
    dnsConfig["proxy-server-nameserver-policy"] = proxyServerPolicy;
  }
  config["dns"] = dnsConfig;

  // 清理机场自带的冗余 rule-providers，避免启动时拉取无用外部列表
  delete config["rule-providers"];

  // 7. 极简全自动进化分流规则
  config["rules"] = [
    // [1] 局域网与私有地址直连（公网海外 IPv6 在 GEOIP,CN 之后统一拦截，既不误杀国内 PCDN/HTTPDNS 的 IPv6，又 0 海外泄露）
    "GEOSITE,private,DIRECT",
    "GEOIP,private,DIRECT,no-resolve",

    // [2] 用户自定义规则（来自 custom.yaml，优先级高于 @cn 与上游，可精准覆盖误伤且不误杀企业 DTLS UDP 443）
    "DOMAIN-SUFFIX,ms,PROXY",
    "DOMAIN-SUFFIX,steamusercontent.com,PROXY",
    "DOMAIN-SUFFIX,guzzoni.apple.com,PROXY",
    "DOMAIN-SUFFIX,configuration.ls.apple.com,PROXY",
    "DOMAIN-SUFFIX,webpubsub.azure.com,PROXY",
    "DOMAIN-SUFFIX,captive.apple.com,DIRECT",
    "DOMAIN-SUFFIX,connectivitycheck.platform.hicloud.com,DIRECT",
    "DOMAIN-SUFFIX,msftconnecttest.com,DIRECT",
    "DOMAIN-SUFFIX,msftncsi.com,DIRECT",
    "DOMAIN-SUFFIX,nexusedgeio.com,DIRECT",
    "DOMAIN-SUFFIX,bytevcloudapi.com,DIRECT",
    "DOMAIN-SUFFIX,bytevcloudvod.com,DIRECT",
    "DOMAIN-SUFFIX,byteicdn.com,DIRECT",

    // [3] 微软 / 苹果 / Steam 等海外大厂的国内专属 CDN 与更新下载直连（位于自定义规则之后，防误伤）
    "GEOSITE,category-games@cn,DIRECT",
    "GEOSITE,microsoft@cn,DIRECT",
    "GEOSITE,apple@cn,DIRECT",

    // [4] 海外 AI / GFW / 非中国域名优先（位于 cn 之前，根治 219 处重叠）
    //     先精准拦截上述海外流量的 QUIC (UDP 443)，强制回退 TCP/HTTP2，不误伤国内 QUIC
    "AND,((NETWORK,UDP),(DST-PORT,443),(OR,((GEOSITE,category-ai-!cn),(GEOSITE,gfw),(GEOSITE,geolocation-!cn)))),REJECT",
    "GEOSITE,category-ai-!cn," + aiRuleTarget,
    "GEOSITE,gfw,PROXY",
    "GEOSITE,geolocation-!cn,PROXY",

    // [5] 国内域名 & 国内 IP 直连（含国内 IPv6 裸连；未收录域名由 #PROXY DNS 解析，0 泄露）
    "GEOSITE,cn,DIRECT",
    "GEOIP,CN,DIRECT",

    // [6] 拦截剩余海外裸 IPv6 + 拦截剩余海外 QUIC + 最终兜底代理（明天新出的 AI 也零漏网）
    "IP-CIDR6,::/0,REJECT,no-resolve",
    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
    "MATCH,PROXY",
  ];

  return config;
}
