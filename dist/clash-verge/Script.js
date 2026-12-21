// Clash Verge Rev / FlClash · 日常分流
// rules-version: 86499d9240e6 | source-version: 6fc0ed6d
// active-marker: DOMAIN,ver-86499d92.src-6fc0ed6d.rules.invalid,REJECT
// 由 scripts/build.py 生成。保持 Rule 模式并开启 TUN。全局模式会跳过分流规则。
const RULES_VERSION = "86499d9240e6";
const SOURCE_VERSION = "6fc0ed6d";
const ACTIVE_MARKER = "ver-86499d92.src-6fc0ed6d.rules.invalid";
const INFO_NODE_PATTERN =
  "剩余流量|流量剩余|已用流量|重置流量|流量重置|套餐流量|剩余|到期|过期|套餐|官网|网址|重置剩余|更新订阅|请更新|订阅|公告|通知|维护|群组|频道|客服|邀请|返利|失联|expire|traffic\\s*reset|reset\\s*in";
const INFO_NODE_REGEX = new RegExp(INFO_NODE_PATTERN, "i");

const PROVIDER_INFO_EXCLUDE = "(?i:" + INFO_NODE_PATTERN + ")";
const PROVIDER_EXCLUDE_TYPE = "Direct|Reject|RejectDrop|Compatible|Pass|PassRule|Rematch";
const CN_DOH = ["https://223.5.5.5/dns-query#DIRECT", "https://1.12.12.12/dns-query#DIRECT"];
const OVERSEAS_DOH = ["https://1.1.1.1/dns-query#PROXY", "https://8.8.8.8/dns-query#PROXY"];

const TEST_URL = "https://www.gstatic.com/generate_204";

function validNode(p) {
  if (!p || typeof p.name !== "string" || !p.name.trim() || INFO_NODE_REGEX.test(p.name)) return false;
  if (/^(DIRECT|REJECT|REJECT-DROP|COMPATIBLE|PASS|PASS-RULE|GLOBAL|PROXY|故障转移|最低延迟)$/i.test(p.name.trim())) return false;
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

// Preserve the first label and give later collisions a free label. Reserve the
// original labels first so e.g. a real "SG [2]" keeps its existing identity.
function subscriptionNodes(nodes) {
  const valid = (Array.isArray(nodes) ? nodes : []).filter(validNode);
  const reserved = Object.create(null);
  const next = Object.create(null);
  valid.forEach(function (node) { reserved[node.name] = true; });
  return valid.map(function (node) {
    const base = node.name;
    if (!next[base]) {
      next[base] = 2;
      return node;
    }
    let label;
    do { label = base + " [" + (next[base]++) + "]"; } while (reserved[label]);
    reserved[label] = true;
    return Object.assign({}, node, {name: label});
  });
}

function main(config, profileName) {
  if (!config || typeof config !== "object" || Array.isArray(config)) config = {};
  config.proxies = subscriptionNodes(config.proxies);
  const realProxyNames = config.proxies.map(function (p) { return p.name; });
  const providers = config["proxy-providers"];
  const providerNames = providers && typeof providers === "object" && !Array.isArray(providers)
    ? Object.keys(providers).filter(function (name) {
        const p = providers[name];
        if (name === "__proto__" || !p || !/^(http|file|inline)$/.test(p.type)) return false;
        if (p.type === "inline") {
          p.payload = subscriptionNodes(p.payload);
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

  // 2. 自适应构建极简策略组（1 节点 / 2+ 自建节点 / 多地区机场 / proxy-providers 订阅）
  const proxyGroups = [];
  const hasProviders = providerNames.length > 0;
  const hasMultipleNodes = realProxyNames.length > 1 || hasProviders;

  // 未保存选择时按订阅顺序主备切换。仍可固定节点或手选最低延迟。
  const mainGroupProxies = hasMultipleNodes
    ? ["故障转移", "最低延迟"].concat(realProxyNames) : realProxyNames.slice();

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

  if (hasMultipleNodes) {
    function healthGroup(name, type, interval) {
      const group = {
        name: name, type: type, url: TEST_URL, interval: interval,
        timeout: 5000, lazy: true, "expected-status": "204", "empty-fallback": "REJECT",
      };
      if (type === "url-test") group.tolerance = 50;
      if (realProxyNames.length) group.proxies = realProxyNames.slice();
      if (hasProviders) {
        group.use = providerNames;
        group["exclude-filter"] = PROVIDER_INFO_EXCLUDE;
        group["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
      }
      return group;
    }
    proxyGroups.push(healthGroup("故障转移", "fallback", 120));
    proxyGroups.push(healthGroup("最低延迟", "url-test", 300));
  }

  // 显式定义 GLOBAL 策略组（位于所有自定义组之后）：
  // 1) 将 PROXY 置顶且不含 DIRECT，解决切到 Global（全局）模式时 Mihomo 默认把 DIRECT 排第一导致全局直连的问题；
  // 2) 按顺序列出全部自定义策略组与真实节点/provider，确保 Clash Verge Rev / FlClash 面板完整展示且排序稳定。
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

  // 3. 接管 IPv6，停用 AAAA 应答，并按日检查 Geo 数据更新。
  config["mode"] = "rule";
  config["ipv6"] = true;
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

  // Verge 先写入界面开关，再用这个全局对象调用 main。只信任宿主传入的开关。
  // 裸脚本默认开启，FlClash 的 Android VPN 由客户端在脚本之后控制。
  const isVerge = typeof globalThis !== "undefined" && globalThis.__verge_config__ === config;
  const origTun = config.tun && typeof config.tun === "object" ? config.tun : {};
  const tunConfig = {
    enable: isVerge ? origTun.enable !== false : true,
    "route-exclude-address": [],
  };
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
  tunConfig["dns-hijack"] = ["any:53", "tcp://any:53"];
  config["tun"] = tunConfig;

  // 机场只提供节点：清理订阅注入的 hosts、规则、旁路入站、网卡绑定与 NTP，不继承机场规则与 DNS。
  ["hosts", "rule-providers", "sub-rules", "listeners", "tunnels", "ebpf", "routing-mark", "interface-name", "ntp"].forEach(function (k) {
    delete config[k];
  });
  config["allow-lan"] = false;
  let policies = {
    "+.ms": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.steamusercontent.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.guzzoni.apple.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.configuration.ls.apple.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.webpubsub.azure.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.accounts.google.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.oauth2.googleapis.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.github.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.raw.githubusercontent.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.captive.apple.com": [
      "system"
    ],
    "+.connectivitycheck.platform.hicloud.com": [
      "system"
    ],
    "+.msftconnecttest.com": [
      "system"
    ],
    "+.msftncsi.com": [
      "system"
    ],
    "+.nexusedgeio.com": [
      "https://223.5.5.5/dns-query#DIRECT",
      "https://1.12.12.12/dns-query#DIRECT"
    ],
    "+.bytevcloudapi.com": [
      "https://223.5.5.5/dns-query#DIRECT",
      "https://1.12.12.12/dns-query#DIRECT"
    ],
    "+.bytevcloudvod.com": [
      "https://223.5.5.5/dns-query#DIRECT",
      "https://1.12.12.12/dns-query#DIRECT"
    ],
    "+.byteicdn.com": [
      "https://223.5.5.5/dns-query#DIRECT",
      "https://1.12.12.12/dns-query#DIRECT"
    ],
    "geosite:private": [
      "system"
    ],
    "+.openai.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.chatgpt.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.oaistatic.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.oaiusercontent.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.claude.ai": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.claude.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.anthropic.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.claudeusercontent.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.gemini.google.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.generativelanguage.googleapis.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.aistudio.google.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.antigravity.google": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.daily-cloudcode-pa.googleapis.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.antigravity.googleapis.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.cloudcode-pa.googleapis.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.githubcopilot.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.chatgpt.livekit.cloud": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.copilot.microsoft.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.notebooklm.google.com": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "geosite:category-ai-!cn": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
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
  if (isVerge) {
    // Verge 2.6 对映射按字典序重排。Mihomo 的 GeoSite 前缀不区分大小写。
    // 保持 private → AI → 国内例外 → 海外 → cn。域名后缀使用最长匹配。
    const ordered = {};
    Object.keys(policies).forEach(function (key) {
      let name = key;
      if (key === "geosite:private") name = "GEOSITE:private";
      else if (key.startsWith("geosite:") && key !== "geosite:cn") name = "G" + key.slice(1);
      ordered[name] = policies[key];
    });
    policies = {};
    Object.keys(ordered).sort().forEach(function (key) { policies[key] = ordered[key]; });
  }
  const denyDns = ["rcode://success"];
  config.dns = {
    enable: true,
    ipv6: false,
    "use-hosts": false,
    "use-system-hosts": false,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "fake-ip-filter-mode": "rule",
    "fake-ip-filter": [
    "DOMAIN-SUFFIX,ms,fake-ip",
    "DOMAIN-SUFFIX,steamusercontent.com,fake-ip",
    "DOMAIN-SUFFIX,guzzoni.apple.com,fake-ip",
    "DOMAIN-SUFFIX,configuration.ls.apple.com,fake-ip",
    "DOMAIN-SUFFIX,webpubsub.azure.com,fake-ip",
    "DOMAIN-SUFFIX,accounts.google.com,fake-ip",
    "DOMAIN-SUFFIX,oauth2.googleapis.com,fake-ip",
    "DOMAIN-SUFFIX,github.com,fake-ip",
    "DOMAIN-SUFFIX,raw.githubusercontent.com,fake-ip",
    "DOMAIN-SUFFIX,captive.apple.com,real-ip",
    "DOMAIN-SUFFIX,connectivitycheck.platform.hicloud.com,real-ip",
    "DOMAIN-SUFFIX,msftconnecttest.com,real-ip",
    "DOMAIN-SUFFIX,msftncsi.com,real-ip",
    "DOMAIN-SUFFIX,nexusedgeio.com,real-ip",
    "DOMAIN-SUFFIX,bytevcloudapi.com,real-ip",
    "DOMAIN-SUFFIX,bytevcloudvod.com,real-ip",
    "DOMAIN-SUFFIX,byteicdn.com,real-ip",
    "DOMAIN-SUFFIX,openai.com,fake-ip",
    "DOMAIN-SUFFIX,chatgpt.com,fake-ip",
    "DOMAIN-SUFFIX,oaistatic.com,fake-ip",
    "DOMAIN-SUFFIX,oaiusercontent.com,fake-ip",
    "DOMAIN-SUFFIX,claude.ai,fake-ip",
    "DOMAIN-SUFFIX,claude.com,fake-ip",
    "DOMAIN-SUFFIX,anthropic.com,fake-ip",
    "DOMAIN-SUFFIX,claudeusercontent.com,fake-ip",
    "DOMAIN-SUFFIX,gemini.google.com,fake-ip",
    "DOMAIN-SUFFIX,generativelanguage.googleapis.com,fake-ip",
    "DOMAIN-SUFFIX,aistudio.google.com,fake-ip",
    "DOMAIN-SUFFIX,antigravity.google,fake-ip",
    "DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,fake-ip",
    "DOMAIN-SUFFIX,antigravity.googleapis.com,fake-ip",
    "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,fake-ip",
    "DOMAIN-SUFFIX,githubcopilot.com,fake-ip",
    "DOMAIN-SUFFIX,chatgpt.livekit.cloud,fake-ip",
    "DOMAIN-SUFFIX,copilot.microsoft.com,fake-ip",
    "DOMAIN-SUFFIX,notebooklm.google.com,fake-ip",
    "GEOSITE,private,real-ip",
    "DOMAIN-SUFFIX,lan,real-ip",
    "DOMAIN-SUFFIX,local,real-ip",
    "DOMAIN-SUFFIX,arpa,real-ip",
    "DOMAIN-SUFFIX,pool.ntp.org,real-ip",
    "DOMAIN-SUFFIX,srv.nintendo.net,real-ip",
    "DOMAIN-SUFFIX,stun.playstation.net,real-ip",
    "DOMAIN-SUFFIX,mcdn.bilivideo.cn,real-ip",
    "DOMAIN,time-ios.apple.com,real-ip",
    "DOMAIN,localhost.ptlogin2.qq.com,real-ip",
    "DOMAIN,localhost.sec.qq.com,real-ip",
    "DOMAIN,localhost.weixin.qq.com,real-ip",
    "DOMAIN,localhost.work.weixin.qq.com,real-ip",
    "DOMAIN,xnotify.xboxlive.com,real-ip",
    "DOMAIN-REGEX,^time\\.[^.]+\\.(com|gov|edu\\.cn|apple\\.com)$,real-ip",
    "DOMAIN-REGEX,^ntp\\.[^.]+\\.com$,real-ip",
    "DOMAIN-REGEX,^xbox\\.[^.]+\\.microsoft\\.com$,real-ip",
    "DOMAIN-REGEX,(^|\\.)stun\\.[^.]+\\.[^.]+(\\.[^.]+)?(\\.[^.]+)?$,real-ip",
    "MATCH,fake-ip"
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
    "DST-PORT,53,REJECT",
    "DOMAIN,ver-86499d92.src-6fc0ed6d.rules.invalid,REJECT",
    "DOMAIN-SUFFIX,ms,REJECT",
    "DOMAIN-SUFFIX,steamusercontent.com,REJECT",
    "DOMAIN-SUFFIX,guzzoni.apple.com,REJECT",
    "DOMAIN-SUFFIX,configuration.ls.apple.com,REJECT",
    "DOMAIN-SUFFIX,webpubsub.azure.com,REJECT",
    "DOMAIN-SUFFIX,accounts.google.com,REJECT",
    "DOMAIN-SUFFIX,oauth2.googleapis.com,REJECT",
    "DOMAIN-SUFFIX,github.com,REJECT",
    "DOMAIN-SUFFIX,raw.githubusercontent.com,REJECT",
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
    "DST-PORT,53,REJECT",
    "DOMAIN,ver-86499d92.src-6fc0ed6d.rules.invalid,REJECT",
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
    "DOMAIN-SUFFIX,accounts.google.com,PROXY",
    "DOMAIN-SUFFIX,accounts.google.com,REJECT",
    "DOMAIN-SUFFIX,oauth2.googleapis.com,PROXY",
    "DOMAIN-SUFFIX,oauth2.googleapis.com,REJECT",
    "DOMAIN-SUFFIX,github.com,PROXY",
    "DOMAIN-SUFFIX,github.com,REJECT",
    "DOMAIN-SUFFIX,raw.githubusercontent.com,PROXY",
    "DOMAIN-SUFFIX,raw.githubusercontent.com,REJECT",
    "DOMAIN-SUFFIX,captive.apple.com,DIRECT",
    "DOMAIN-SUFFIX,connectivitycheck.platform.hicloud.com,DIRECT",
    "DOMAIN-SUFFIX,msftconnecttest.com,DIRECT",
    "DOMAIN-SUFFIX,msftncsi.com,DIRECT",
    "DOMAIN-SUFFIX,nexusedgeio.com,DIRECT",
    "DOMAIN-SUFFIX,bytevcloudapi.com,DIRECT",
    "DOMAIN-SUFFIX,bytevcloudvod.com,DIRECT",
    "DOMAIN-SUFFIX,byteicdn.com,DIRECT",
    "GEOSITE,private,DIRECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,category-ai-!cn)),REJECT",
    "DOMAIN-SUFFIX,openai.com,PROXY",
    "DOMAIN-SUFFIX,openai.com,REJECT",
    "DOMAIN-SUFFIX,chatgpt.com,PROXY",
    "DOMAIN-SUFFIX,chatgpt.com,REJECT",
    "DOMAIN-SUFFIX,oaistatic.com,PROXY",
    "DOMAIN-SUFFIX,oaistatic.com,REJECT",
    "DOMAIN-SUFFIX,oaiusercontent.com,PROXY",
    "DOMAIN-SUFFIX,oaiusercontent.com,REJECT",
    "DOMAIN-SUFFIX,claude.ai,PROXY",
    "DOMAIN-SUFFIX,claude.ai,REJECT",
    "DOMAIN-SUFFIX,claude.com,PROXY",
    "DOMAIN-SUFFIX,claude.com,REJECT",
    "DOMAIN-SUFFIX,anthropic.com,PROXY",
    "DOMAIN-SUFFIX,anthropic.com,REJECT",
    "DOMAIN-SUFFIX,claudeusercontent.com,PROXY",
    "DOMAIN-SUFFIX,claudeusercontent.com,REJECT",
    "DOMAIN-SUFFIX,gemini.google.com,PROXY",
    "DOMAIN-SUFFIX,gemini.google.com,REJECT",
    "DOMAIN-SUFFIX,generativelanguage.googleapis.com,PROXY",
    "DOMAIN-SUFFIX,generativelanguage.googleapis.com,REJECT",
    "DOMAIN-SUFFIX,aistudio.google.com,PROXY",
    "DOMAIN-SUFFIX,aistudio.google.com,REJECT",
    "DOMAIN-SUFFIX,antigravity.google,PROXY",
    "DOMAIN-SUFFIX,antigravity.google,REJECT",
    "DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,PROXY",
    "DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,REJECT",
    "DOMAIN-SUFFIX,antigravity.googleapis.com,PROXY",
    "DOMAIN-SUFFIX,antigravity.googleapis.com,REJECT",
    "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,PROXY",
    "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,REJECT",
    "DOMAIN-SUFFIX,githubcopilot.com,PROXY",
    "DOMAIN-SUFFIX,githubcopilot.com,REJECT",
    "DOMAIN-SUFFIX,chatgpt.livekit.cloud,PROXY",
    "DOMAIN-SUFFIX,chatgpt.livekit.cloud,REJECT",
    "DOMAIN-SUFFIX,copilot.microsoft.com,PROXY",
    "DOMAIN-SUFFIX,copilot.microsoft.com,REJECT",
    "DOMAIN-SUFFIX,notebooklm.google.com,PROXY",
    "DOMAIN-SUFFIX,notebooklm.google.com,REJECT",
    "GEOSITE,category-ai-!cn,PROXY",
    "GEOSITE,category-ai-!cn,REJECT",
    "GEOSITE,category-games@cn,DIRECT",
    "GEOSITE,microsoft@cn,DIRECT",
    "GEOSITE,apple@cn,DIRECT",
    "AND,((NETWORK,UDP),(DST-PORT,443),(OR,((GEOSITE,gfw),(GEOSITE,geolocation-!cn)))),REJECT",
    "GEOSITE,gfw,PROXY",
    "GEOSITE,gfw,REJECT",
    "GEOSITE,geolocation-!cn,PROXY",
    "GEOSITE,geolocation-!cn,REJECT",
    "GEOSITE,cn,DIRECT",
    "GEOIP,private,DIRECT,no-resolve",
    "GEOIP,CN,DIRECT,no-resolve",
    "IP-CIDR6,::/0,REJECT,no-resolve",
    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
    "MATCH,PROXY",
    "MATCH,REJECT"
  ];
  }
  if (isVerge && typeof console !== "undefined" && typeof console.log === "function") {
    console.log(
      "[proxy-rules-hub] active rules-version=" + RULES_VERSION +
      " source=" + SOURCE_VERSION +
      " marker=" + ACTIVE_MARKER +
      " mode=" + (empty ? "empty" : "daily") +
      " nodes=" + realProxyNames.length +
      " providers=" + providerNames.length
    );
  }
  return config;
}
