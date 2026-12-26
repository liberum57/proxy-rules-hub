// Clash Verge Rev / FlClash · 日常分流
// rules-version: 77ad3c4bd708 | source-version: fa239647
// active-marker: DOMAIN,ver-77ad3c4b.src-fa239647.rules.invalid,REJECT
// 由 scripts/build.py 生成。保持 Rule 模式并开启 TUN。全局模式会跳过分流规则。
const RULES_VERSION = "77ad3c4bd708";
const SOURCE_VERSION = "fa239647";
const ACTIVE_MARKER = "ver-77ad3c4b.src-fa239647.rules.invalid";
const INFO_NODE_PATTERN =
  "剩余流量|流量剩余|已用流量|重置流量|流量重置|套餐流量|剩余|到期|过期|套餐|官网|网址|重置剩余|更新订阅|请更新|订阅|公告|通知|维护|群组|频道|客服|邀请|返利|失联|expire|traffic\\s*reset|reset\\s*in";
const INFO_NODE_REGEX = new RegExp(INFO_NODE_PATTERN, "i");

const CN_DOH = ["https://223.5.5.5/dns-query#DIRECT", "https://1.12.12.12/dns-query#DIRECT"];
const OVERSEAS_DOH = ["https://1.1.1.1/dns-query#PROXY", "https://8.8.8.8/dns-query#PROXY"];

// Only explicit network adapters. Never merge a subscription into the output.
const PROTOCOLS = /^(ss|ssr|socks5|http|vmess|vless|snell|trojan|hysteria|hysteria2|wireguard|tuic|shadowquic|gost-relay|ssh|mieru|anytls|sudoku|masque|trusttunnel)$/;
const RESERVED = /^(DIRECT|REJECT|REJECT-DROP|COMPATIBLE|PASS|PASS-RULE|REMATCH|GLOBAL|PROXY|DNS|故障转移|最低延迟|__proto__|constructor|prototype)$/i;

// Translate common node aliases and prefer explicit certificate pins over skip-cert-verify.
// A certificate pin is distinct from the browser-like client-fingerprint.
function normalizeNodeTLS(node) {
  const v = node.type === "vmess" || node.type === "vless";
  if (!v && !/^(http|trojan|hysteria|hysteria2|tuic|anytls|masque|trusttunnel|gost-relay|shadowquic)$/.test(node.type)) return true;
  const field = v ? "servername" : "sni";
  const alias = v ? node.sni : node.servername;
  if (!node[field] && typeof alias === "string" && /^[a-z0-9][a-z0-9.-]*$/i.test(alias.trim())) {
    node[field] = alias.trim();
  }
  if (node.type === "hysteria2" && !node.fingerprint) {
    const pin = node.pinSHA256 || node["pin-sha256"];
    if (pin) {
      if (typeof pin !== "string") return false;
      const hex = pin.trim().replace(/:/g, "");
      if (!/^[a-f0-9]{64}$/i.test(hex)) return false;
      node.fingerprint = hex.toLowerCase();
    }
  }
  // When a node provides an explicit SHA-256 certificate pin, never weaken it with skip-cert-verify.
  if (typeof node.fingerprint === "string" && node.fingerprint.trim()) {
    delete node["skip-cert-verify"];
  }
  return true;
}

function cleanNode(p) {
  if (!p || typeof p !== "object" || Array.isArray(p) || typeof p.name !== "string") return null;
  const name = p.name.trim();
  if (!name || RESERVED.test(name) || INFO_NODE_REGEX.test(name) || /[\r\n\x00]/.test(name)) return null;
  if (typeof p.type !== "string" || !PROTOCOLS.test(p.type)) return null;
  if (typeof p.server !== "string" || !p.server.trim()) return null;
  const port = p.port;
  if (!((typeof port === "number" || typeof port === "string") && /^\d{1,5}$/.test(String(port))
        && Number(port) > 0 && Number(port) <= 65535)) return null;
  const node = {};
  let skipCertVerify;
  Object.keys(p).forEach(function (key) {
    const k = key.toLowerCase().replace(/_/g, "-");
    if (k === "skip-cert-verify") {
      if (typeof p[key] === "boolean") skipCertVerify = p[key];
      return;
    }
    if (/^(__proto__|--proto--|prototype|constructor|dialer-proxy|interface-name|routing-mark|bind-address|ip-version|certificate|private-key-path|ca|ca-str|client-cert|client-key|proxy-provider)$/.test(k)) return;
    node[key] = p[key];
  });
  if (skipCertVerify === true) node["skip-cert-verify"] = true;
  else if (skipCertVerify === false) node["skip-cert-verify"] = false;
  node.name = name;
  node.port = Number(port);
  return normalizeNodeTLS(node) ? node : null;
}

// Preserve the first label and give later collisions a free label. Reserve the
// original labels first so e.g. a real "SG [2]" keeps its existing identity.
function subscriptionNodes(nodes) {
  const valid = nodes.map(cleanNode).filter(Boolean);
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

// Verge 2.6 compares its snapshot before restoring it. Omitting a key also triggers a warning.
function preserveVergeSettings(src, config) {
  const pipe = src["external-controller-pipe"];
  if (src["external-controller"] !== "" || typeof pipe !== "string" || !pipe.startsWith("\\\\.\\pipe\\")) return;
  // Windows Verge has already applied these settings. Never import a TCP controller or other listeners.
  for (const key of ["external-controller", "external-controller-pipe", "external-controller-cors",
                     "secret", "mixed-port", "log-level", "unified-delay"]) {
    if (Object.prototype.hasOwnProperty.call(src, key)) config[key] = src[key];
  }
  // Unsaved TUN fields can come from the subscription. Echo only present Windows defaults.
  const tun = src.tun || {};
  if (tun.device === "Mihomo") config.tun.device = tun.device;
  if (tun["dns-mode"] === "") config.tun["dns-mode"] = tun["dns-mode"];
  if (tun.mtu === 1500) config.tun.mtu = tun.mtu;
}

function main(input, profileName) {
  const isVerge = typeof globalThis !== "undefined" && globalThis.__verge_config__ === input;
  try {
    const src = input && typeof input === "object" && !Array.isArray(input) ? input : {};
    const candidates = Array.isArray(src.proxies) ? src.proxies.slice() : [];
    const providers = src["proxy-providers"];
    if (providers && typeof providers === "object" && !Array.isArray(providers)) {
      Object.keys(providers).forEach(function (key) {
        const p = providers[key];
        if (p && p.type === "inline" && Array.isArray(p.payload)) {
          p.payload.forEach(function (node) { candidates.push(node); });
        }
      });
    }
    const config = personalConfig(subscriptionNodes(candidates), isVerge, !(isVerge && src.tun && src.tun.enable === false));
    if (isVerge) preserveVergeSettings(src, config);
    return config;
  } catch (error) {
    // Never return the airport object, even on malformed data.
    return personalConfig([], isVerge, true);
  }
}

function personalConfig(nodes, isVerge, tunEnabled) {
  // Verge restores its own control plane and GUI TUN fields after the script.
  const config = {proxies: nodes, "proxy-providers": {}};
  const realProxyNames = nodes.map(function (p) { return p.name; });
  const empty = !nodes.length;
  // A missing selection falls back to the first real node. Block only when no nodes remain.
  config["proxy-groups"] = [
    {name: "PROXY", type: "select", proxies: empty ? ["REJECT"] : realProxyNames, "empty-fallback": "REJECT"},
    {name: "GLOBAL", type: "select", proxies: ["PROXY"].concat(realProxyNames), "empty-fallback": "REJECT"},
  ];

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

  const tunConfig = {enable: tunEnabled, "route-exclude-address": []};
  tunConfig.stack = "mixed";
  tunConfig["inet4-address"] = ["198.18.0.1/30"];
  tunConfig["inet6-address"] = ["fdfe:dcba:9876::1/126"];
  tunConfig["auto-route"] = true;
  tunConfig["auto-detect-interface"] = true;
  tunConfig["strict-route"] = true;
  tunConfig["dns-hijack"] = ["any:53", "tcp://any:53"];
  config["tun"] = tunConfig;

  config["allow-lan"] = false;
  let policies = {
    "+.ms": [
      "https://1.1.1.1/dns-query#PROXY",
      "https://8.8.8.8/dns-query#PROXY"
    ],
    "+.steamserver.net": [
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
    "+.cable.auth.com": [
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
    "DOMAIN-SUFFIX,steamserver.net,fake-ip",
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
    "DOMAIN-SUFFIX,cable.auth.com,real-ip",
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
    "DOMAIN,ver-77ad3c4b.src-fa239647.rules.invalid,REJECT",
    "DOMAIN-SUFFIX,ms,REJECT",
    "DOMAIN-SUFFIX,steamserver.net,REJECT",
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
    "DOMAIN,ver-77ad3c4b.src-fa239647.rules.invalid,REJECT",
    "DOMAIN-SUFFIX,ms,PROXY",
    "DOMAIN-SUFFIX,ms,REJECT",
    "DOMAIN-SUFFIX,steamserver.net,PROXY",
    "DOMAIN-SUFFIX,steamserver.net,REJECT",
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
    "DOMAIN-SUFFIX,cable.auth.com,DIRECT",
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
    if (isVerge) {
      // Windows only. Keep DNS guards, explicit blocks, custom proxies and LAN handling.
      const ai = "PROCESS-PATH-REGEX,(?i)^[a-z]:\\\\(?:.*\\\\)?(?:chatgpt|codex|claude|gemini|antigravity|(?:WindowsApps\\\\(?:OpenAI\\.(?:Codex(?:PrimaryRuntime\\.[^\\\\]+)?|ChatGPT[^\\\\]*)|Claude)_[^\\\\]+|AppData\\\\Local\\\\(?:OpenAI\\\\Codex\\\\(?:bin|runtimes)|AnthropicClaude|Google\\\\Gemini|Programs\\\\Antigravity|antigravity-updater|Claude-Data\\\\claude_[^\\\\]+\\\\claude-code|Packages\\\\Claude_[^\\\\]+\\\\LocalCache\\\\Roaming)|AppData\\\\Roaming\\\\Claude\\\\claude-code|\\.codex\\\\(?:\\.sandbox-bin|plugins\\\\(?:\\.plugin-appserver|cache\\\\openai-bundled)|\\.tmp\\\\bundled-marketplaces\\\\openai-bundled))\\\\.*)\\.exe$";
      const remote = "(" + ai + "),(NOT,((GEOSITE,private))),(NOT,((GEOIP,private,no-resolve)))";
      const match = "AND,(" + remote + ")";
      config.rules.splice(23, 0,
        "AND,((NETWORK,UDP),(DST-PORT,443)," + remote + "),REJECT",
        match + ",PROXY", match + ",REJECT");
    }
  }
  if (isVerge && typeof console !== "undefined" && typeof console.log === "function") {
    console.log(
      "[proxy-rules-hub] active rules-version=" + RULES_VERSION +
      " source=" + SOURCE_VERSION +
      " marker=" + ACTIVE_MARKER +
      " mode=" + (empty ? "empty" : "daily") +
      " nodes=" + realProxyNames.length
    );
  }
  return config;
}
