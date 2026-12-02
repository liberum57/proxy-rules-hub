// Clash Verge Rev 全局扩展脚本（一劳永逸 · 极简零漏 · 自动进化 · 全节点自适应）
// 由 proxy-rules-hub/scripts/build.py 自动生成，请勿直接手改，需调整自定义域名请修改 custom.yaml
// 兼容：单节点自建 VPS / 多节点自建 VPS（如 hy2+reality）/ 大型多地区机场订阅（自动过滤信息节点 + 自动隔离 AI 避开港俄）

const INFO_NODE_REGEX =
  /剩余|流量|到期|过期|套餐|官网|网址|重置|更新|订阅|公告|通知|维护|群组|频道|客服|邀请|返利|失联|expire|traffic|reset/i;

// OpenAI / Claude / Gemini / Meta Muse 等主流 AI 封锁地区（港澳俄中，兼容中英文大小写节点名且零误伤）
const AI_BLOCKED_REGION_STRICT =
  /香港|澳门|俄罗斯|中国|回国|🇭🇰|🇲🇴|🇷🇺|🇨🇳|(?:^|[^A-Za-z])(?:HK|HKT|HKBN|MO|RU|CN)(?:[^A-Za-z]|$)/;
const AI_BLOCKED_REGION_EN = /hong\s*kong|macau|macao|russia/i;

function isAiBlockedRegion(name) {
  return AI_BLOCKED_REGION_STRICT.test(name) || AI_BLOCKED_REGION_EN.test(name);
}

const CN_DOH = [
  "https://223.5.5.5/dns-query#DIRECT",
  "https://1.12.12.12/dns-query#DIRECT",
];

const OVERSEAS_DOH = [
  "https://1.1.1.1/dns-query#PROXY",
  "https://8.8.8.8/dns-query#PROXY",
];

const TEST_URL = "https://www.gstatic.com/generate_204";

function ensureDirectTag(server) {
  if (typeof server !== "string") return server;
  if (server.indexOf("#") !== -1) return server;
  // 纯 IP 或 DoH/DoT 加上 #DIRECT，避免开启 respect-rules 后解析节点域名死循环
  return server + "#DIRECT";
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
      return p && p.name && !INFO_NODE_REGEX.test(p.name);
    })
    .map(function (p) {
      return p.name;
    });

  // 安全兜底：如果极端情况下所有节点都被过滤掉，则保留全部节点
  if (realProxyNames.length === 0 && allProxies.length > 0) {
    realProxyNames = allProxies
      .filter(function (p) {
        return p && p.name;
      })
      .map(function (p) {
        return p.name;
      });
  }

  // 若既无 proxies 又无 proxy-providers，原样返回防止报错
  if (realProxyNames.length === 0 && providerNames.length === 0) {
    return config;
  }

  // 2. 自适应构建极简策略组（1 节点 / 2+ 自建节点 / 多地区含港俄机场）
  const proxyGroups = [];
  const hasMultipleNodes = realProxyNames.length > 1 || providerNames.length > 0;

  // 检测是否同时包含「AI 封锁地区节点」与「AI 可用地区节点」
  const hasBlockedAiNode = realProxyNames.some(function (n) {
    return isAiBlockedRegion(n);
  });
  const aiSafeNames = realProxyNames.filter(function (n) {
    return !isAiBlockedRegion(n);
  });
  const needDedicatedAiGroup = hasBlockedAiNode && aiSafeNames.length > 0;
  const aiRuleTarget = needDedicatedAiGroup ? "AI 专用" : "PROXY";

  // 主入口策略组：固定命名为 PROXY（与 DNS #PROXY 完全对齐，换任何节点永不失效）
  const mainGroupProxies = [];
  if (hasMultipleNodes) {
    mainGroupProxies.push("故障转移");
    mainGroupProxies.push("最低延迟");
  }
  for (let i = 0; i < realProxyNames.length; i++) {
    mainGroupProxies.push(realProxyNames[i]);
  }
  if (!hasMultipleNodes) {
    mainGroupProxies.push("DIRECT");
  }

  const mainGroup = {
    name: "PROXY",
    type: "select",
    proxies: mainGroupProxies,
  };
  if (providerNames.length > 0) {
    mainGroup.use = providerNames;
  }
  proxyGroups.push(mainGroup);

  // 多地区含港俄节点的机场：自动生成精简「AI 专用」组（排除港澳俄节点，默认固定非港俄节点防频繁跳 IP 风控）
  if (needDedicatedAiGroup) {
    proxyGroups.push({
      name: "AI 专用",
      type: "select",
      proxies: aiSafeNames.concat(["PROXY"]),
    });
  }

  // 多节点配置：自动生成故障转移（优先首选节点如 hy2，断流时秒切备用如 reality）+ 最低延迟测速
  if (hasMultipleNodes) {
    const fallbackGroup = {
      name: "故障转移",
      type: "fallback",
      url: TEST_URL,
      interval: 120,
      lazy: true,
    };
    const urlTestGroup = {
      name: "最低延迟",
      type: "url-test",
      url: TEST_URL,
      interval: 300,
      tolerance: 50,
      lazy: true,
    };
    if (realProxyNames.length > 0) {
      fallbackGroup.proxies = realProxyNames.slice();
      urlTestGroup.proxies = realProxyNames.slice();
    }
    if (providerNames.length > 0) {
      fallbackGroup.use = providerNames;
      urlTestGroup.use = providerNames;
    }
    proxyGroups.push(fallbackGroup);
    proxyGroups.push(urlTestGroup);
  }

  config["proxy-groups"] = proxyGroups;

  // 3. 基础内核性能与 Geo 数据库「每日自动更新进化」
  config["mode"] = "rule";
  config["ipv6"] = false;
  config["unified-delay"] = true;
  config["tcp-concurrent"] = true;
  config["find-process-mode"] = "always";
  config["keep-alive-idle"] = 60;
  config["keep-alive-interval"] = 15;
  config["geodata-mode"] = true;
  config["geo-auto-update"] = true;
  config["geo-update-interval"] = 24;
  config["geox-url"] = {
    geoip: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat",
    geosite: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat",
    mmdb: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb",
    asn: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb",
  };
  config["profile"] = {
    "store-selected": true,
    "store-fake-ip": true,
  };

  // 4. 域名嗅探（兜底直连 IP / 应用内置 DoH 场景，防止按 IP 误判）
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
    "skip-domain": ["Mijia Cloud", "dlg.io.mi.com", "+.push.apple.com"],
  };

  // 5. TUN 优化参数（保留 Clash Verge 界面上的 TUN 开关状态，不强行覆盖开关）
  const origTun = config.tun && typeof config.tun === "object" ? config.tun : {};
  config["tun"] = {
    enable: typeof origTun.enable === "boolean" ? origTun.enable : true,
    stack: "mixed",
    device: "Mihomo",
    "auto-route": true,
    "auto-detect-interface": true,
    "strict-route": true,
    "endpoint-independent-nat": true,
    "dns-hijack": ["any:53", "tcp://any:53"],
    mtu: 1500,
  };

  // 6. 零泄漏 DNS 体系（自动兼容原订阅的自定义节点解析 DNS，如魔戒的 edgequery）
  const origDns = config.dns && typeof config.dns === "object" ? config.dns : {};
  const origProxyDns = Array.isArray(origDns["proxy-server-nameserver"])
    ? origDns["proxy-server-nameserver"].map(ensureDirectTag)
    : [];
  const mergedProxyServerDns = uniqueList(origProxyDns.concat(CN_DOH));

  // 构建严格有序的 nameserver-policy（与 rules 优先级 100% 镜像对齐）
  const nameserverPolicy = {};

  // 6a. 仅保留原订阅针对「自身代理节点域名」的定制解析（如魔戒的 edgequery），防止机场脏规则污染正常域名
  const proxyServerHosts = {};
  for (let i = 0; i < allProxies.length; i++) {
    if (allProxies[i] && typeof allProxies[i].server === "string") {
      proxyServerHosts[allProxies[i].server.toLowerCase()] = true;
    }
  }
  const serverHostList = Object.keys(proxyServerHosts);

  if (origDns["nameserver-policy"] && typeof origDns["nameserver-policy"] === "object") {
    const origPolicy = origDns["nameserver-policy"];
    const origKeys = Object.keys(origPolicy);
    for (let i = 0; i < origKeys.length; i++) {
      const k = origKeys[i];
      if (/^(geosite|rule-set):/i.test(k.trim())) continue;
      const kLower = k.toLowerCase();
      const isForProxyServer = serverHostList.some(function (h) {
        return kLower.indexOf(h) !== -1;
      });
      if (!isForProxyServer) continue;
      const val = origPolicy[k];
      if (Array.isArray(val)) {
        nameserverPolicy[k] = val.map(ensureDirectTag);
      } else if (typeof val === "string") {
        nameserverPolicy[k] = ensureDirectTag(val);
      }
    }
  }

  // 6b. 私有地址 + 海外大厂国内 CDN + 自定义直连补充 -> 国内加密 DoH (#DIRECT)
  nameserverPolicy["geosite:private,category-games@cn,microsoft@cn,apple@cn"] = CN_DOH.slice();
  nameserverPolicy["+.msftconnecttest.com,+.msftncsi.com,+.nexusedgeio.com"] = CN_DOH.slice();

  // 6c. 海外 AI / GFW / 非中国域名 / 自定义代理 -> 严格走代理加密 DoH (#PROXY)，先于 geosite:cn
  nameserverPolicy["geosite:category-ai-!cn,gfw,geolocation-!cn"] = OVERSEAS_DOH.slice();
  nameserverPolicy["+.ms"] = OVERSEAS_DOH.slice();

  // 6d. 其余国内域名 -> 国内加密 DoH (#DIRECT)
  nameserverPolicy["geosite:cn"] = CN_DOH.slice();

  config["dns"] = {
    enable: true,
    ipv6: false,
    "use-hosts": false,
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
      "localhost.work.weixin.qq.com",
      "+.srv.nintendo.net",
      "+.stun.playstation.net",
      "xbox.*.microsoft.com",
      "xnotify.xboxlive.com",
      "+.mcdn.bilivideo.cn",
      "+.msftconnecttest.com",
      "+.msftncsi.com",
      "+.nexusedgeio.com",
    ],
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "respect-rules": true,
    "proxy-server-nameserver": mergedProxyServerDns,
    "direct-nameserver": CN_DOH.slice(),
    nameserver: OVERSEAS_DOH.slice(),
    "nameserver-policy": nameserverPolicy,
  };

  // 清理机场自带的冗余 rule-providers 与陈旧静态 hosts
  delete config["rule-providers"];
  delete config["hosts"];

  // 7. 极简全自动进化分流规则
  config["rules"] = [
    // [1] 局域网与私有地址直连
    "GEOSITE,private,DIRECT",
    "GEOIP,private,DIRECT,no-resolve",

    // [2] 微软 / 苹果 / Steam 等海外大厂的国内专属 CDN 与更新下载直连（0 冲突，防偷跑流量）
    "GEOSITE,category-games@cn,DIRECT",
    "GEOSITE,microsoft@cn,DIRECT",
    "GEOSITE,apple@cn,DIRECT",

    // [3] 自定义直连补充（来自 custom.yaml）
    "DOMAIN-SUFFIX,msftconnecttest.com,DIRECT",
    "DOMAIN-SUFFIX,msftncsi.com,DIRECT",
    "DOMAIN-SUFFIX,nexusedgeio.com,DIRECT",

    // [4] 海外 AI / GFW / 非中国域名 / 自定义代理优先（位于 cn 之前，根治重叠与 .ms 泄漏）
    //     先精准拦截上述海外流量的 QUIC (UDP 443)，强制回退 TCP/HTTP2，不误伤国内 QUIC
    "AND,((NETWORK,UDP),(DST-PORT,443),(OR,((GEOSITE,category-ai-!cn),(GEOSITE,gfw),(GEOSITE,geolocation-!cn),(DOMAIN-SUFFIX,ms)))),REJECT",
    "GEOSITE,category-ai-!cn," + aiRuleTarget,
    "GEOSITE,gfw,PROXY",
    "GEOSITE,geolocation-!cn,PROXY",
    "DOMAIN-SUFFIX,ms,PROXY",

    // [5] 国内域名 & 国内 IP 直连（含未收录的国内小众站点与国内 QUIC；未收录域名由 #PROXY DNS 解析，0 泄露）
    "GEOSITE,cn,DIRECT",
    "GEOIP,CN,DIRECT",

    // [6] 其余未收录海外流量的 QUIC 拦截 + 最终兜底代理（明天新出的 AI 也零漏网）
    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
    "MATCH,PROXY",
  ];

  return config;
}
