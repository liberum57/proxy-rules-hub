// Clash Verge Rev / Mihomo Party / FlClash · 日常分流
// 由 scripts/build.py 生成。保持 Rule 模式并开启 TUN；全局模式会跳过规则。
const INFO_NODE_PATTERN =
  "剩余流量|流量剩余|已用流量|重置流量|流量重置|套餐流量|剩余|到期|过期|套餐|官网|网址|重置剩余|更新订阅|请更新|订阅|公告|通知|维护|群组|频道|客服|邀请|返利|失联|expire|traffic\\s*reset|reset\\s*in";
const INFO_NODE_REGEX = new RegExp(INFO_NODE_PATTERN, "i");

// OpenAI / Claude / Gemini / Meta Muse 等主流 AI 封锁地区（港澳俄中白俄伊朗朝鲜）
// 1) 易与英文单词混淆的 LED 和 BY 仅匹配大写；SHA 排除 SHA256/SHA512；移除 CAN 防止误杀加拿大节点
const AI_BLOCKED_STRICT_PATTERN =
  "香港|澳门|俄罗斯|中国|回国|北京|上海|深圳|广州|成都|白俄|伊朗|朝鲜|🇭🇰|🇲🇴|🇷🇺|🇨🇳|🇧🇾|🇮🇷|🇰🇵|(?:^|[^A-Za-z])(?:LED|BY)(?:[^A-Za-z]|$)|(?:^|[^A-Za-z])SHA(?:[^A-Za-z0-9]|0[0-9]|$)";
// 2) 无英文歧义的英文地名、机场三字码、运营商码与 CN（排除 CN2 优质线路）不区分大小写，防止 hk-01 / hkg-01 / cn-01 等小写节点漏网
const AI_BLOCKED_EN_PATTERN =
  "hong\\s*kong|macau|macao|russia|moscow|beijing|shanghai|shenzhen|guangzhou|china|belarus|iran|north\\s*korea|(?:^|[^A-Za-z])(?:ru|mo|ir|kp|hk|hkg|hkt|hkbn|mfm|mow|svo|pek|pkx|pvg|szx|ctu)(?:[^A-Za-z]|$)|(?:^|[^A-Za-z])cn(?:[^A-Za-z2]|$)";
const AI_BLOCKED_REGION_STRICT = new RegExp(AI_BLOCKED_STRICT_PATTERN);
const AI_BLOCKED_REGION_EN = new RegExp(AI_BLOCKED_EN_PATTERN, "i");

// 给 proxy-providers 策略组使用的 Mihomo Go RE2 exclude-filter（严格大写段用 (?-i:...)，防误杀 "by"/"led" 等小写词）
const PROVIDER_INFO_EXCLUDE = "(?i:" + INFO_NODE_PATTERN + ")";
const PROVIDER_AI_EXCLUDE =
  "(?i:" + INFO_NODE_PATTERN + "|" + AI_BLOCKED_EN_PATTERN + ")|(?-i:" + AI_BLOCKED_STRICT_PATTERN + ")";
const PROVIDER_EXCLUDE_TYPE = "Direct|Reject|RejectDrop|Compatible|Pass|PassRule|Rematch";
const CN_DOH = ["https://223.5.5.5/dns-query#DIRECT", "https://1.12.12.12/dns-query#DIRECT"];
const OVERSEAS_DOH = ["https://1.1.1.1/dns-query#PROXY", "https://8.8.8.8/dns-query#PROXY"];

const TEST_URL = "https://www.gstatic.com/generate_204";

function isAiBlockedRegion(name) {
  return AI_BLOCKED_REGION_STRICT.test(name) || AI_BLOCKED_REGION_EN.test(name);
}

function validNode(p) {
  if (!p || typeof p.name !== "string" || !p.name.trim() || INFO_NODE_REGEX.test(p.name)) return false;
  if (/^(DIRECT|REJECT|REJECT-DROP|COMPATIBLE|PASS|PASS-RULE|GLOBAL|PROXY|AI 专用|故障转移|最低延迟)$/i.test(p.name.trim())) return false;
  const type = typeof p.type === "string" ? p.type.trim() : "";
  return !!type && !/^(direct|reject|reject-drop|compatible|pass|pass-rule|rematch)$/i.test(type);
}

function uniqueList(arr) {
  const seen = Object.create(null);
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

function main(config, profileName) {
  if (!config || typeof config !== "object" || Array.isArray(config)) config = {};
  config.proxies = (Array.isArray(config.proxies) ? config.proxies : []).filter(validNode);
  const realProxyNames = config.proxies.map(function (p) { return p.name; });
  const providers = config["proxy-providers"];
  const providerNames = providers && typeof providers === "object" && !Array.isArray(providers)
    ? Object.keys(providers).filter(function (name) {
        const p = providers[name];
        if (name === "__proto__" || !p || !/^(http|file|inline)$/.test(p.type)) return false;
        if (p.type === "inline") {
          p.payload = Array.isArray(p.payload) ? p.payload.filter(validNode) : [];
          return p.payload.length > 0;
        }
        return p.type === "http" ? !!p.url : !!p.path;
      }) : [];
  const cleanProviders = {};
  providerNames.forEach(function (n) { cleanProviders[n] = providers[n]; });
  config["proxy-providers"] = cleanProviders;
  const empty = !realProxyNames.length && !providerNames.length;
  if (empty && typeof console !== "undefined" && typeof console.warn === "function") {
    console.warn("订阅无有效节点，已阻止外网。请检查订阅。");
  }

  // 2. 自适应构建极简策略组（1 节点 / 2+ 自建节点 / 多地区含港俄机场 / proxy-providers 订阅）
  const proxyGroups = [];
  const hasProviders = providerNames.length > 0;
  const hasMultipleNodes = realProxyNames.length > 1 || hasProviders;

  const aiSafeNames = realProxyNames.filter(function (n) {
    return !isAiBlockedRegion(n);
  });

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
    proxies: empty ? ["REJECT"] : mainGroupProxies,
    "empty-fallback": "REJECT",
  };
  if (hasProviders) {
    mainGroup.use = providerNames;
    mainGroup["exclude-filter"] = PROVIDER_INFO_EXCLUDE;
    mainGroup["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
  }
  proxyGroups.push(mainGroup);

  // AI 始终使用独立选择器。没有合格节点时只允许 REJECT，不跟随普通故障转移。
  const aiGroup = { name: "AI 专用", type: "select", "empty-fallback": "REJECT" };
  if (aiSafeNames.length) aiGroup.proxies = aiSafeNames;
  if (hasProviders) {
    aiGroup.use = providerNames;
    aiGroup["exclude-filter"] = PROVIDER_AI_EXCLUDE;
    aiGroup["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
  } else if (!aiSafeNames.length) {
    aiGroup.proxies = ["REJECT"];
  }
  proxyGroups.push(aiGroup);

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
  //    接管 IPv6 并关闭 AAAA 应答，日常模式仍允许国内 IPv6 直连。，防双栈旁路泄露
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

  // 只保留设备参数。订阅的路由白名单、排除项、UID/应用过滤等不能绕过 TUN。
  const origTun = config.tun && typeof config.tun === "object" ? config.tun : {};
  const tunConfig = { enable: true, "route-exclude-address": [] };
  if (typeof origTun.device === "string" && origTun.device.trim()) tunConfig.device = origTun.device;
  if (typeof origTun.mtu === "number" && origTun.mtu > 0) tunConfig.mtu = origTun.mtu;
  if (Object.prototype.hasOwnProperty.call(origTun, "dns-mode")) {
    tunConfig["dns-mode"] = origTun["dns-mode"] === "hijack" ? "hijack" : "";
  }
  tunConfig.stack = "mixed";
  tunConfig["inet4-address"] = ["198.18.0.1/30"];
  tunConfig["inet6-address"] = ["fdfe:dcba:9876::1/126"];
  tunConfig["auto-route"] = true;
  tunConfig["auto-detect-interface"] = true;
  tunConfig["strict-route"] = true;
  tunConfig["endpoint-independent-nat"] = true;
  tunConfig["dns-hijack"] = ["any:53", "tcp://any:53"];
  config["tun"] = tunConfig;

  // 订阅不能指定引导 DNS、ECS、hosts 或旁路入站。私有节点请在可信本地配置中单独设置。
  ["hosts", "rule-providers", "sub-rules", "listeners", "tunnels"].forEach(function (k) {
    delete config[k];
  });
  config["allow-lan"] = false;
  const policies = {
    "geosite:private": [
      "system"
    ],
    "+.ms,+.steamusercontent.com,+.guzzoni.apple.com,+.configuration.ls.apple.com,+.webpubsub.azure.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.captive.apple.com,+.connectivitycheck.platform.hicloud.com,+.msftconnecttest.com,+.msftncsi.com": [
      "system"
    ],
    "+.nexusedgeio.com,+.bytevcloudapi.com,+.bytevcloudvod.com,+.byteicdn.com": [
      "https://223.5.5.5/dns-query#DIRECT",
      "https://1.12.12.12/dns-query#DIRECT"
    ],
    "+.openai.com,+.chatgpt.com,+.oaistatic.com,+.oaiusercontent.com,+.claude.ai,+.claude.com,+.anthropic.com,+.claudeusercontent.com,+.gemini.google.com,+.generativelanguage.googleapis.com,+.aistudio.google.com,+.antigravity.google,+.daily-cloudcode-pa.googleapis.com": [
      "https://1.1.1.1/dns-query#AI 专用",
      "https://8.8.8.8/dns-query#AI 专用"
    ],
    "geosite:category-ai-!cn": [
      "https://1.1.1.1/dns-query#AI 专用",
      "https://8.8.8.8/dns-query#AI 专用"
    ],
    "geosite:category-games@cn,microsoft@cn,apple@cn": [
      "https://223.5.5.5/dns-query#DIRECT",
      "https://1.12.12.12/dns-query#DIRECT"
    ],
    "geosite:gfw,geolocation-!cn": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "geosite:cn": [
      "https://223.5.5.5/dns-query#DIRECT",
      "https://1.12.12.12/dns-query#DIRECT"
    ]
  };
  const denyDns = ["rcode://success"];
  config.dns = {
    enable: true,
    ipv6: false,
    "use-hosts": false,
    "use-system-hosts": false,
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
    "+.byteicdn.com"
  ],
    "default-nameserver": ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"],
    "respect-rules": true,
    "proxy-server-nameserver": empty ? denyDns : CN_DOH.slice(),
    "direct-nameserver": empty ? denyDns : CN_DOH.slice(),
    "direct-nameserver-follow-policy": true,
    nameserver: empty ? denyDns : OVERSEAS_DOH.slice(),
    "nameserver-policy": empty ? {} : policies,
  };

  // 空订阅不信任原始规则。关闭 Fake-IP 应答和自动更新，避免误以为外网可用。
  if (empty) {
    config["geo-auto-update"] = false;
    config.dns["enhanced-mode"] = "redir-host";
    config.dns["fake-ip-filter"] = [];
    config.rules = [
    "DST-PORT,853,REJECT",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
    "IP-CIDR,255.255.255.255/32,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    "IP-CIDR6,ff00::/8,DIRECT,no-resolve",
    "MATCH,REJECT"
  ];
  } else {
    config.rules = [
    "DST-PORT,853,REJECT",
    "GEOSITE,private,DIRECT",
    "GEOIP,private,DIRECT,no-resolve",
    "DOMAIN-SUFFIX,ms,PROXY",
    "DOMAIN-SUFFIX,ms,REJECT",
    "DOMAIN-SUFFIX,steamusercontent.com,PROXY",
    "DOMAIN-SUFFIX,steamusercontent.com,REJECT",
    "DOMAIN-SUFFIX,guzzoni.apple.com,PROXY",
    "DOMAIN-SUFFIX,guzzoni.apple.com,REJECT",
    "DOMAIN-SUFFIX,configuration.ls.apple.com,PROXY",
    "DOMAIN-SUFFIX,configuration.ls.apple.com,REJECT",
    "DOMAIN-SUFFIX,webpubsub.azure.com,PROXY",
    "DOMAIN-SUFFIX,webpubsub.azure.com,REJECT",
    "DOMAIN-SUFFIX,captive.apple.com,DIRECT",
    "DOMAIN-SUFFIX,connectivitycheck.platform.hicloud.com,DIRECT",
    "DOMAIN-SUFFIX,msftconnecttest.com,DIRECT",
    "DOMAIN-SUFFIX,msftncsi.com,DIRECT",
    "DOMAIN-SUFFIX,nexusedgeio.com,DIRECT",
    "DOMAIN-SUFFIX,bytevcloudapi.com,DIRECT",
    "DOMAIN-SUFFIX,bytevcloudvod.com,DIRECT",
    "DOMAIN-SUFFIX,byteicdn.com,DIRECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,category-ai-!cn)),REJECT",
    "DOMAIN-SUFFIX,openai.com,AI 专用",
    "DOMAIN-SUFFIX,openai.com,REJECT",
    "DOMAIN-SUFFIX,chatgpt.com,AI 专用",
    "DOMAIN-SUFFIX,chatgpt.com,REJECT",
    "DOMAIN-SUFFIX,oaistatic.com,AI 专用",
    "DOMAIN-SUFFIX,oaistatic.com,REJECT",
    "DOMAIN-SUFFIX,oaiusercontent.com,AI 专用",
    "DOMAIN-SUFFIX,oaiusercontent.com,REJECT",
    "DOMAIN-SUFFIX,claude.ai,AI 专用",
    "DOMAIN-SUFFIX,claude.ai,REJECT",
    "DOMAIN-SUFFIX,claude.com,AI 专用",
    "DOMAIN-SUFFIX,claude.com,REJECT",
    "DOMAIN-SUFFIX,anthropic.com,AI 专用",
    "DOMAIN-SUFFIX,anthropic.com,REJECT",
    "DOMAIN-SUFFIX,claudeusercontent.com,AI 专用",
    "DOMAIN-SUFFIX,claudeusercontent.com,REJECT",
    "DOMAIN-SUFFIX,gemini.google.com,AI 专用",
    "DOMAIN-SUFFIX,gemini.google.com,REJECT",
    "DOMAIN-SUFFIX,generativelanguage.googleapis.com,AI 专用",
    "DOMAIN-SUFFIX,generativelanguage.googleapis.com,REJECT",
    "DOMAIN-SUFFIX,aistudio.google.com,AI 专用",
    "DOMAIN-SUFFIX,aistudio.google.com,REJECT",
    "DOMAIN-SUFFIX,antigravity.google,AI 专用",
    "DOMAIN-SUFFIX,antigravity.google,REJECT",
    "DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,AI 专用",
    "DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,REJECT",
    "GEOSITE,category-ai-!cn,AI 专用",
    "GEOSITE,category-ai-!cn,REJECT",
    "GEOSITE,category-games@cn,DIRECT",
    "GEOSITE,microsoft@cn,DIRECT",
    "GEOSITE,apple@cn,DIRECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(OR,((GEOSITE,category-ai-!cn),(GEOSITE,gfw),(GEOSITE,geolocation-!cn)))),REJECT",
    "GEOSITE,gfw,PROXY",
    "GEOSITE,gfw,REJECT",
    "GEOSITE,geolocation-!cn,PROXY",
    "GEOSITE,geolocation-!cn,REJECT",
    "GEOSITE,cn,DIRECT",
    "GEOIP,CN,DIRECT",
    "IP-CIDR6,::/0,REJECT,no-resolve",
    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
    "MATCH,PROXY",
    "MATCH,REJECT"
  ];
  }
  return config;
}
