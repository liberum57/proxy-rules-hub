// Clash Verge Rev / FlClash · 日常分流
// 由 scripts/build.py 生成。保持 Rule 模式并开启 TUN。全局模式会跳过分流规则。
const RULES_VERSION = "__RULES_VERSION__";
const SOURCE_VERSION = "__SOURCE_VERSION__";
const ACTIVE_MARKER = "__ACTIVE_MARKER_DOMAIN__";
const INFO_NODE_PATTERN =
  __INFO_NODE_PATTERN__;
const INFO_NODE_REGEX = new RegExp(INFO_NODE_PATTERN, "i");

const CN_DOH = __CN_DOH__;
const OVERSEAS_DOH = __REMOTE_DOH__;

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
    geoip: __GEOIP_URL__,
    geosite: __GEOSITE_URL__,
    mmdb: __MMDB_URL__,
    asn: __ASN_URL__,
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
  let policies = __DNS_POLICIES__;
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
    "fake-ip-filter": __FAKE_IP_FILTER__,
    "default-nameserver": __BOOTSTRAP_DOH__,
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
    config.rules = __EMPTY_RULES__;
  } else {
    config.rules = __DAILY_RULES__;
    if (isVerge) {
      // Windows only. Keep DNS guards, explicit blocks, custom proxies and LAN handling.
      const ai = __WINDOWS_AI_RULE__;
      const remote = "(" + ai + "),(NOT,((GEOSITE,private))),(NOT,((GEOIP,private,no-resolve)))";
      const match = "AND,(" + remote + ")";
      config.rules.splice(__FIRST_DIRECT_INDEX__, 0,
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
