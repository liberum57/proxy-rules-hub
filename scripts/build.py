#!/usr/bin/env python3
"""
Zero-dependency builder for proxy-rules-hub.
Reads custom.yaml and generates synchronized routing configs for 3 clients (2 artifacts + version manifest):
  1. Clash Verge Rev / FlClash -> dist/clash-verge/Script.js
  2. Shadowrocket (iOS)        -> dist/shadowrocket/rules.conf
  3. Version summary           -> dist/VERSION.md

Maintenance Map:
  - Add/remove direct/proxy/reject domains -> edit `custom.yaml` only, then run `python -W error scripts/build.py`
  - Change CDN mirror                      -> edit `JSDELIVR_HOST` below (single source of truth)
  - Update an upstream rule list URL       -> edit `GEOX_URLS` / `SHADOWROCKET_RULES_URLS` below
  - Run offline & native regression tests  -> `python -m unittest discover -s tests -v`
"""

from hashlib import sha256
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CUSTOM_YAML = os.path.join(ROOT, "custom.yaml")
DIST_DIR = os.path.join(ROOT, "dist")

# Official jsDelivr primary CDN host (single source of truth across all generated configs;
# avoids unofficial testingcf alias WAF/403 flakes & future deprecation).
JSDELIVR_HOST = "cdn.jsdelivr.net"
REPO_SLUG = "liberum57/proxy-rules-hub"
SHADOWROCKET_UPDATE_URL = f"https://raw.githubusercontent.com/{REPO_SLUG}/main/dist/shadowrocket/rules.conf"

RULES_VERSION_RE = re.compile(r"rules-version:\s*([a-f0-9]{12})")
SOURCE_VERSION_RE = re.compile(r"source-version:\s*([a-f0-9]{8})")
ACTIVE_MARKER_RE = re.compile(r"active-marker:\s*(DOMAIN,ver-[a-f0-9]{8}\.src-[a-f0-9]{8}\.rules\.invalid,REJECT)")


def jsd(path):
    return f"https://{JSDELIVR_HOST}/gh/{path}"


GEOX_URLS = {
    "geoip": jsd("MetaCubeX/meta-rules-dat@release/geoip.dat"),
    "geosite": jsd("MetaCubeX/meta-rules-dat@release/geosite.dat"),
    "mmdb": jsd("MetaCubeX/meta-rules-dat@release/country.mmdb"),
    "asn": jsd("MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb"),
}

SHADOWROCKET_RULES_URLS = {
    "private": jsd("Loyalsoldier/surge-rules@release/ruleset/private.txt"),
    "steam_cn": jsd("MetaCubeX/meta-rules-dat@meta/geo/geosite/classical/steam@cn.list"),
    "microsoft_cn": jsd("MetaCubeX/meta-rules-dat@meta/geo/geosite/classical/microsoft@cn.list"),
    "apple_cn": jsd("MetaCubeX/meta-rules-dat@meta/geo/geosite/classical/apple@cn.list"),
    "ai": jsd("Repcz/Tool@X/Surge/Rules/AI.list"),
    "gfw": jsd("Loyalsoldier/surge-rules@release/ruleset/gfw.txt"),
    "proxy_domain_set": jsd("Loyalsoldier/surge-rules@release/proxy.txt"),
    "direct_domain_set": jsd("Loyalsoldier/surge-rules@release/direct.txt"),
}

VALID_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$")

# Pure Captive Portal / LAN check domains that MUST use local DHCP DNS (not external DoH)
CAPTIVE_DOMAINS = {
    "captive.apple.com",
    "connectivitycheck.platform.hicloud.com",
    "msftconnecttest.com",
    "msftncsi.com",
}

# Permanent IETF RFC private/local/loopback/multicast CIDRs (inline with explicit no-resolve)
INLINE_PRIVATE_CIDRS = [
    ("IP-CIDR", "10.0.0.0/8"),
    ("IP-CIDR", "100.64.0.0/10"),
    ("IP-CIDR", "127.0.0.0/8"),
    ("IP-CIDR", "169.254.0.0/16"),
    ("IP-CIDR", "172.16.0.0/12"),
    ("IP-CIDR", "192.168.0.0/16"),
    ("IP-CIDR", "224.0.0.0/4"),
    ("IP-CIDR", "255.255.255.255/32"),
    ("IP-CIDR6", "::1/128"),
    ("IP-CIDR6", "fc00::/7"),
    ("IP-CIDR6", "fe80::/10"),
    ("IP-CIDR6", "ff00::/8"),
]

# Explicit pins protect common AI services even if a GeoSite update drops an entry.
AI_SUFFIXES = (
    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
    "claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com",
    "gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com",
    "antigravity.google", "daily-cloudcode-pa.googleapis.com",
    "antigravity.googleapis.com", "cloudcode-pa.googleapis.com", "githubcopilot.com",
    "chatgpt.livekit.cloud", "copilot.microsoft.com", "notebooklm.google.com",
)
# Windows desktop entry points and Guard-owned runtimes. Never match shared tools by basename.
WINDOWS_AI_PATH = (
    r"(?i)^[a-z]:\\(?:.*\\)?(?:chatgpt|codex|claude|gemini|antigravity|(?:"
    r"WindowsApps\\(?:OpenAI\.(?:Codex(?:PrimaryRuntime\.[^\\]+)?|ChatGPT[^\\]*)|Claude)_[^\\]+|"
    r"AppData\\Local\\(?:OpenAI\\Codex\\(?:bin|runtimes)|AnthropicClaude|Google\\Gemini|"
    r"Programs\\Antigravity|antigravity-updater|Claude-Data\\claude_[^\\]+\\claude-code|"
    r"Packages\\Claude_[^\\]+\\LocalCache\\Roaming)|AppData\\Roaming\\Claude\\claude-code|"
    r"\.codex\\(?:\.sandbox-bin|plugins\\(?:\.plugin-appserver|cache\\openai-bundled)|"
    r"\.tmp\\bundled-marketplaces\\openai-bundled))\\.*)\.exe$"
)
BOOTSTRAP = ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"]
CN_DOH = [url + "#DIRECT" for url in BOOTSTRAP]
REMOTE_DOH = ["https://1.1.1.1/dns-query#PROXY", "https://8.8.8.8/dns-query#PROXY"]
INFO_NODE_PATTERN = (
    "剩余流量|流量剩余|已用流量|重置流量|流量重置|套餐流量|剩余|到期|过期|套餐|官网|网址|重置剩余|"
    "更新订阅|请更新|订阅|公告|通知|维护|群组|频道|客服|邀请|返利|失联|"
    "expire|traffic\\s*reset|reset\\s*in"
)
DNS_PORT_GUARD = ["DST-PORT,853,REJECT", "DST-PORT,53,REJECT"]
UNTRUSTED_SUBSCRIPTION_KEYS = [
    "hosts",
    "rule-providers",
    "sub-rules",
    "listeners",
    "tunnels",
    "ebpf",
    "routing-mark",
    "interface-name",
    "ntp", "tls", "external-controller-tls", "external-ui", "authentication",
    "ss-config", "vmess-config", "tuic-server", "external-doh-server", "experimental",
]
_VER_PLACEHOLDER = "__RULES_VERSION__"
_SRC_PLACEHOLDER = "__SOURCE_VERSION__"
_MARKER_PLACEHOLDER = "__ACTIVE_MARKER_DOMAIN__"


def source_version(cfg):
    """Deterministic 8-hex fingerprint of parsed custom.yaml shared across all clients."""
    canonical = json.dumps(
        {k: cfg[k] for k in ("direct_domains", "proxy_domains", "reject_domains")},
        ensure_ascii=False,
        sort_keys=True,
    )
    return sha256(canonical.encode("utf-8")).hexdigest()[:8]


def apply_version_metadata(template_text, comment, src_ver):
    """Attach deterministic rules-version, source-version, and RFC 2606 active-marker rule."""
    rules_ver = sha256(template_text.encode("utf-8")).hexdigest()[:12]
    marker_domain = f"ver-{rules_ver[:8]}.src-{src_ver}.rules.invalid"
    marker_rule = f"DOMAIN,{marker_domain},REJECT"
    rendered = (
        template_text
        .replace(_VER_PLACEHOLDER, rules_ver)
        .replace(_SRC_PLACEHOLDER, src_ver)
        .replace(_MARKER_PLACEHOLDER, marker_domain)
    )
    first, body = rendered.split("\n", 1)
    return (
        f"{first}\n"
        f"{comment} rules-version: {rules_ver} | source-version: {src_ver}\n"
        f"{comment} active-marker: {marker_rule}\n"
        f"{body}"
    )


def extract_version_info(text):
    """Parse version header metadata from a generated artifact."""
    m_ver = RULES_VERSION_RE.search(text)
    m_src = SOURCE_VERSION_RE.search(text)
    m_marker = ACTIVE_MARKER_RE.search(text)
    if not (m_ver and m_src and m_marker):
        raise ValueError("Missing version metadata header in generated artifact")
    return {
        "rules_version": m_ver.group(1),
        "source_version": m_src.group(1),
        "active_marker": m_marker.group(1),
    }


def parse_custom_yaml(path):
    """Minimal, strict stdlib parser for custom.yaml with domain sanitization & validation."""
    cfg = {
        "direct_domains": [],
        "proxy_domains": [],
        "reject_domains": [],
    }
    current_key = None
    explicit_empty = {}
    with open(path, "r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, 1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            m_key = re.match(r"^([a-zA-Z0-9_]+)\s*:\s*(\[\s*\])?$", line)
            if m_key:
                key = m_key.group(1)
                if key not in cfg:
                    raise ValueError(f"Unknown key in custom.yaml:{line_no}: {key}")
                if key in explicit_empty:
                    raise ValueError(f"Duplicate key in custom.yaml:{line_no}: {key}")
                explicit_empty[key] = bool(m_key.group(2))
                current_key = None if explicit_empty[key] else key
                continue
            if re.match(r"^-\s+", line) and current_key is not None:
                val = line[1:].strip().lower()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                    val = val[1:-1]
                # Strip accidental leading ., +., *. so generated rules never break Mihomo/Shadowrocket
                val = re.sub(r"^(\+\.|\*\.|\.)+", "", val)
                if (len(val) > 253 or any(len(label) > 63 for label in val.split("."))
                        or not VALID_DOMAIN_RE.fullmatch(val)):
                    raise ValueError(f"Invalid domain in custom.yaml:{line_no}")
                if val not in cfg[current_key]:
                    cfg[current_key].append(val)
                continue
            raise ValueError(f"Invalid line in custom.yaml:{line_no}")
    for key, domains in cfg.items():
        if key not in explicit_empty:
            raise ValueError(f"Missing category in custom.yaml: {key}")
        if not domains and not explicit_empty[key]:
            raise ValueError(f"Empty category in custom.yaml: use {key}: []")
    check_domain_conflicts(cfg)
    return cfg


def covering_suffix(domain, suffixes):
    """Return the entry equal to domain or one of its parents, if any."""
    labels = domain.split(".")
    return next((s for s in (".".join(labels[i:]) for i in range(len(labels))) if s in suffixes), None)


def check_domain_conflicts(cfg):
    """Reject entries that can never match, and direct entries that would bypass the AI pins."""
    order = ("reject_domains", "proxy_domains", "direct_domains")
    for i, higher in enumerate(order):
        for lower in order[i + 1:]:
            for domain in cfg[lower]:
                parent = covering_suffix(domain, cfg[higher])
                if parent:
                    raise ValueError(f"{lower}: {domain} never applies, {higher}: {parent} has priority")
    for domain in cfg["direct_domains"]:
        pin = covering_suffix(domain, AI_SUFFIXES) or next(
            (s for s in AI_SUFFIXES if covering_suffix(s, [domain])), None)
        if pin:
            raise ValueError(f"direct_domains: {domain} would bypass the protected AI domain {pin}")


def split_direct_domains(cfg):
    """Separate captive portal domains (need local DHCP DNS) from regular direct CDN domains."""
    captive = [d for d in cfg["direct_domains"] if d in CAPTIVE_DOMAINS]
    other_direct = [d for d in cfg["direct_domains"] if d not in CAPTIVE_DOMAINS]
    return captive, other_direct


def get_fake_ip_filter(cfg):
    # Preserve the domain on TUN connections to explicitly proxied names,
    # even beneath a direct CDN or LAN suffix. Rejected names need the empty
    # DNS response instead of a synthetic address.
    rules = []
    for domains, action in [(cfg["reject_domains"], "real-ip"), (cfg["proxy_domains"], "fake-ip"),
                            (cfg["direct_domains"], "real-ip"), (AI_SUFFIXES, "fake-ip")]:
        rules.extend(f"DOMAIN-SUFFIX,{domain},{action}" for domain in domains)
    rules.append("GEOSITE,private,real-ip")
    for domain in ("lan", "local", "arpa", "pool.ntp.org", "srv.nintendo.net",
                   "stun.playstation.net", "mcdn.bilivideo.cn"):
        rules.append(f"DOMAIN-SUFFIX,{domain},real-ip")
    for domain in ("time-ios.apple.com", "localhost.ptlogin2.qq.com", "localhost.sec.qq.com",
                   "localhost.weixin.qq.com", "localhost.work.weixin.qq.com", "xnotify.xboxlive.com"):
        rules.append(f"DOMAIN,{domain},real-ip")
    rules.extend([
        r"DOMAIN-REGEX,^time\.[^.]+\.(com|gov|edu\.cn|apple\.com)$,real-ip",
        r"DOMAIN-REGEX,^ntp\.[^.]+\.com$,real-ip",
        r"DOMAIN-REGEX,^xbox\.[^.]+\.microsoft\.com$,real-ip",
        r"DOMAIN-REGEX,(^|\.)stun\.[^.]+\.[^.]+(\.[^.]+)?(\.[^.]+)?$,real-ip",
        "MATCH,fake-ip",
    ])
    return rules


def get_mihomo_quic_overseas_rule():
    # Block QUIC only for major overseas geosite pools (user custom proxy_domains sit above & are exempt from UDP 443 DTLS/TURN collateral damage)
    return "AND,((NETWORK,UDP),(DST-PORT,443),(OR,((GEOSITE,gfw),(GEOSITE,geolocation-!cn)))),REJECT"


def mihomo_rules(cfg, marker_domain=None):
    # Mihomo skips unsupported UDP adapters. Fail at the SAME match before
    # a less specific domain, CN IP or the core's implicit DIRECT can win.
    # TUN hands intercepted DNS to the internal resolver before route lookup.
    # If a client only hijacks UDP, an ordinary TCP/53 flow must not fall through.
    rules = DNS_PORT_GUARD.copy()
    if marker_domain:
        rules.append(f"DOMAIN,{marker_domain},REJECT")

    def guarded(match, target="PROXY"):
        rules.extend([f"{match},{target}", f"{match},REJECT"])

    for domain in cfg["reject_domains"]:
        rules.append(f"DOMAIN-SUFFIX,{domain},REJECT")
    for domain in cfg["proxy_domains"]:
        guarded(f"DOMAIN-SUFFIX,{domain}")
    rules.extend(f"DOMAIN-SUFFIX,{d},DIRECT" for d in cfg["direct_domains"])
    rules.append("GEOSITE,private,DIRECT")
    # AI precedes the broad @cn lists. Keep QUIC rejection ahead of its TCP route.
    rules.append("AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,category-ai-!cn)),REJECT")
    for domain in AI_SUFFIXES:
        guarded(f"DOMAIN-SUFFIX,{domain}")
    guarded("GEOSITE,category-ai-!cn")
    rules.extend(["GEOSITE,category-games@cn,DIRECT", "GEOSITE,microsoft@cn,DIRECT",
                  "GEOSITE,apple@cn,DIRECT", get_mihomo_quic_overseas_rule()])
    guarded("GEOSITE,gfw")
    guarded("GEOSITE,geolocation-!cn")
    # A known domain wins even if sniffing also supplied a local address.
    # Literal LAN and domestic addresses still work for apps using HTTPDNS.
    rules.extend(["GEOSITE,cn,DIRECT", "GEOIP,private,DIRECT,no-resolve", "GEOIP,CN,DIRECT,no-resolve",
                  "IP-CIDR6,::/0,REJECT,no-resolve"])
    rules.append("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
    guarded("MATCH")
    return rules


def dns_policies(cfg):
    captive, direct = split_direct_domains(cfg)
    policies = {}
    higher_priority = set()

    def suffixes(domains, upstream):
        # Routing is first-match, while adjacent DNS suffixes use the longest
        # match. Omit lower-priority children shadowed by an earlier parent.
        for domain in domains:
            labels = domain.split(".")
            if any(".".join(labels[i:]) in higher_priority for i in range(len(labels))):
                continue
            policies["+." + domain] = upstream
        higher_priority.update(domains)

    suffixes(cfg["reject_domains"], ["rcode://success"])
    suffixes(cfg["proxy_domains"], REMOTE_DOH)
    suffixes(captive, ["system"])
    suffixes(direct, CN_DOH)
    policies["geosite:private"] = ["system"]
    suffixes(AI_SUFFIXES, REMOTE_DOH)
    policies["geosite:category-ai-!cn"] = REMOTE_DOH
    policies["geosite:category-games@cn,microsoft@cn,apple@cn"] = CN_DOH
    policies["geosite:gfw,geolocation-!cn"] = REMOTE_DOH
    policies["geosite:cn"] = CN_DOH
    return policies


def build_clash_verge_script(cfg):
    src_ver = source_version(cfg)
    policies = dns_policies(cfg)
    rules = mihomo_rules(cfg, marker_domain=_MARKER_PLACEHOLDER)
    first_direct = next(i for i, rule in enumerate(rules) if rule.endswith(",DIRECT"))
    fake_ip_filter = get_fake_ip_filter(cfg)
    # This branch must work even on a fresh device with no Geo databases.
    empty_rules = (
        DNS_PORT_GUARD
        + [f"DOMAIN,{_MARKER_PLACEHOLDER},REJECT"]
        + [f"DOMAIN-SUFFIX,{domain},REJECT" for domain in cfg["reject_domains"] + cfg["proxy_domains"]]
        + [f"{kind},{net},DIRECT,no-resolve" for kind, net in INLINE_PRIVATE_CIDRS]
        + ["MATCH,REJECT"]
    )

    def js_block(value):
        return json.dumps(value, ensure_ascii=False, indent=2).replace("\n", "\n  ")

    script = rf"""// Clash Verge Rev / FlClash · 日常分流
// 由 scripts/build.py 生成。保持 Rule 模式并开启 TUN。全局模式会跳过分流规则。
const RULES_VERSION = "{_VER_PLACEHOLDER}";
const SOURCE_VERSION = "{_SRC_PLACEHOLDER}";
const ACTIVE_MARKER = "{_MARKER_PLACEHOLDER}";
const INFO_NODE_PATTERN =
  {json.dumps(INFO_NODE_PATTERN, ensure_ascii=False)};
const INFO_NODE_REGEX = new RegExp(INFO_NODE_PATTERN, "i");

const CN_DOH = {json.dumps(CN_DOH)};
const OVERSEAS_DOH = {json.dumps(REMOTE_DOH)};

// Only explicit network adapters. Never merge a subscription into the output.
const PROTOCOLS = /^(ss|ssr|socks5|http|vmess|vless|snell|trojan|hysteria|hysteria2|wireguard|tuic|shadowquic|gost-relay|ssh|mieru|anytls|sudoku|masque|trusttunnel)$/;
const RESERVED = /^(DIRECT|REJECT|REJECT-DROP|COMPATIBLE|PASS|PASS-RULE|REMATCH|GLOBAL|PROXY|DNS|故障转移|最低延迟|__proto__|constructor|prototype)$/i;

// Translate common node aliases and prefer explicit certificate pins over skip-cert-verify.
// A certificate pin is distinct from the browser-like client-fingerprint.
function normalizeNodeTLS(node) {{
  const v = node.type === "vmess" || node.type === "vless";
  if (!v && !/^(http|trojan|hysteria|hysteria2|tuic|anytls|masque|trusttunnel|gost-relay|shadowquic)$/.test(node.type)) return true;
  const field = v ? "servername" : "sni";
  const alias = v ? node.sni : node.servername;
  if (!node[field] && typeof alias === "string" && /^[a-z0-9][a-z0-9.-]*$/i.test(alias.trim())) {{
    node[field] = alias.trim();
  }}
  if (node.type === "hysteria2" && !node.fingerprint) {{
    const pin = node.pinSHA256 || node["pin-sha256"];
    if (pin) {{
      if (typeof pin !== "string") return false;
      const hex = pin.trim().replace(/:/g, "");
      if (!/^[a-f0-9]{{64}}$/i.test(hex)) return false;
      node.fingerprint = hex.toLowerCase();
    }}
  }}
  // When a node provides an explicit SHA-256 certificate pin, never weaken it with skip-cert-verify.
  if (typeof node.fingerprint === "string" && node.fingerprint.trim()) {{
    delete node["skip-cert-verify"];
  }}
  return true;
}}

function cleanNode(p) {{
  if (!p || typeof p !== "object" || Array.isArray(p) || typeof p.name !== "string") return null;
  const name = p.name.trim();
  if (!name || RESERVED.test(name) || INFO_NODE_REGEX.test(name) || /[\r\n\x00]/.test(name)) return null;
  if (typeof p.type !== "string" || !PROTOCOLS.test(p.type)) return null;
  if (typeof p.server !== "string" || !p.server.trim()) return null;
  const port = p.port;
  if (!((typeof port === "number" || typeof port === "string") && /^\d{{1,5}}$/.test(String(port))
        && Number(port) > 0 && Number(port) <= 65535)) return null;
  const node = {{}};
  let skipCertVerify;
  Object.keys(p).forEach(function (key) {{
    const k = key.toLowerCase().replace(/_/g, "-");
    if (k === "skip-cert-verify") {{
      if (typeof p[key] === "boolean") skipCertVerify = p[key];
      return;
    }}
    if (/^(__proto__|--proto--|prototype|constructor|dialer-proxy|interface-name|routing-mark|bind-address|ip-version|certificate|private-key-path|ca|ca-str|client-cert|client-key|proxy-provider)$/.test(k)) return;
    node[key] = p[key];
  }});
  if (skipCertVerify === true) node["skip-cert-verify"] = true;
  else if (skipCertVerify === false) node["skip-cert-verify"] = false;
  node.name = name;
  node.port = Number(port);
  return normalizeNodeTLS(node) ? node : null;
}}

// Preserve the first label and give later collisions a free label. Reserve the
// original labels first so e.g. a real "SG [2]" keeps its existing identity.
function subscriptionNodes(nodes) {{
  const valid = nodes.map(cleanNode).filter(Boolean);
  const reserved = Object.create(null);
  const next = Object.create(null);
  valid.forEach(function (node) {{ reserved[node.name] = true; }});
  return valid.map(function (node) {{
    const base = node.name;
    if (!next[base]) {{
      next[base] = 2;
      return node;
    }}
    let label;
    do {{ label = base + " [" + (next[base]++) + "]"; }} while (reserved[label]);
    reserved[label] = true;
    return Object.assign({{}}, node, {{name: label}});
  }});
}}

// Verge 2.6 compares its snapshot before restoring it. Omitting a key also triggers a warning.
function preserveVergeSettings(src, config) {{
  const pipe = src["external-controller-pipe"];
  if (src["external-controller"] !== "" || typeof pipe !== "string" || !pipe.startsWith("\\\\.\\pipe\\")) return;
  // Windows Verge has already applied these settings. Never import a TCP controller or other listeners.
  for (const key of ["external-controller", "external-controller-pipe", "external-controller-cors",
                     "secret", "mixed-port", "log-level", "unified-delay"]) {{
    if (Object.prototype.hasOwnProperty.call(src, key)) config[key] = src[key];
  }}
  // Unsaved TUN fields can come from the subscription. Echo only present Windows defaults.
  const tun = src.tun || {{}};
  if (tun.device === "Mihomo") config.tun.device = tun.device;
  if (tun["dns-mode"] === "") config.tun["dns-mode"] = tun["dns-mode"];
  if (tun.mtu === 1500) config.tun.mtu = tun.mtu;
}}

function main(input, profileName) {{
  const isVerge = typeof globalThis !== "undefined" && globalThis.__verge_config__ === input;
  try {{
    const src = input && typeof input === "object" && !Array.isArray(input) ? input : {{}};
    const candidates = Array.isArray(src.proxies) ? src.proxies.slice() : [];
    const providers = src["proxy-providers"];
    if (providers && typeof providers === "object" && !Array.isArray(providers)) {{
      Object.keys(providers).forEach(function (key) {{
        const p = providers[key];
        if (p && p.type === "inline" && Array.isArray(p.payload)) {{
          p.payload.forEach(function (node) {{ candidates.push(node); }});
        }}
      }});
    }}
    const config = personalConfig(subscriptionNodes(candidates), isVerge, !(isVerge && src.tun && src.tun.enable === false));
    if (isVerge) preserveVergeSettings(src, config);
    return config;
  }} catch (error) {{
    // Never return the airport object, even on malformed data.
    return personalConfig([], isVerge, true);
  }}
}}

function personalConfig(nodes, isVerge, tunEnabled) {{
  // Verge restores its own control plane and GUI TUN fields after the script.
  const config = {{proxies: nodes, "proxy-providers": {{}}}};
  const realProxyNames = nodes.map(function (p) {{ return p.name; }});
  const empty = !nodes.length;
  // A missing selection falls back to the first real node. Block only when no nodes remain.
  config["proxy-groups"] = [
    {{name: "PROXY", type: "select", proxies: empty ? ["REJECT"] : realProxyNames, "empty-fallback": "REJECT"}},
    {{name: "GLOBAL", type: "select", proxies: ["PROXY"].concat(realProxyNames), "empty-fallback": "REJECT"}},
  ];

  // 3. 接管 IPv6，停用 AAAA 应答，并按日检查 Geo 数据更新。
  config["mode"] = "rule";
  config["ipv6"] = true;
  config["geodata-mode"] = true;
  config["geo-auto-update"] = true;
  config["geo-update-interval"] = 24;
  config["geox-url"] = {{
    geoip: "{GEOX_URLS['geoip']}",
    geosite: "{GEOX_URLS['geosite']}",
    mmdb: "{GEOX_URLS['mmdb']}",
    asn: "{GEOX_URLS['asn']}",
  }};
  config["profile"] = {{
    "store-selected": true,
    "store-fake-ip": true,
  }};

  // 4. 域名嗅探（兜底直连 IP / 应用内置 DoH 场景；跳过米家、Apple Push、Git SSH 443）
  config["sniffer"] = {{
    enable: true,
    "force-dns-mapping": true,
    "parse-pure-ip": true,
    "override-destination": true,
    sniff: {{
      HTTP: {{ ports: [80, "8080-8880"] }},
      TLS: {{ ports: [443, 8443] }},
      QUIC: {{ ports: [443, 8443] }},
    }},
    "skip-domain": ["+.io.mi.com", "dlg.io.mi.com", "+.push.apple.com", "ssh.github.com"],
  }};

  const tunConfig = {{enable: tunEnabled, "route-exclude-address": []}};
  tunConfig.stack = "mixed";
  tunConfig["inet4-address"] = ["198.18.0.1/30"];
  tunConfig["inet6-address"] = ["fdfe:dcba:9876::1/126"];
  tunConfig["auto-route"] = true;
  tunConfig["auto-detect-interface"] = true;
  tunConfig["strict-route"] = true;
  tunConfig["dns-hijack"] = ["any:53", "tcp://any:53"];
  config["tun"] = tunConfig;

  config["allow-lan"] = false;
  let policies = {js_block(policies)};
  if (isVerge) {{
    // Verge 2.6 对映射按字典序重排。Mihomo 的 GeoSite 前缀不区分大小写。
    // 保持 private → AI → 国内例外 → 海外 → cn。域名后缀使用最长匹配。
    const ordered = {{}};
    Object.keys(policies).forEach(function (key) {{
      let name = key;
      if (key === "geosite:private") name = "GEOSITE:private";
      else if (key.startsWith("geosite:") && key !== "geosite:cn") name = "G" + key.slice(1);
      ordered[name] = policies[key];
    }});
    policies = {{}};
    Object.keys(ordered).sort().forEach(function (key) {{ policies[key] = ordered[key]; }});
  }}
  const denyDns = ["rcode://success"];
  config.dns = {{
    enable: true,
    ipv6: false,
    "use-hosts": false,
    "use-system-hosts": false,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "fake-ip-filter-mode": "rule",
    "fake-ip-filter": {js_block(fake_ip_filter)},
    "default-nameserver": {json.dumps(BOOTSTRAP)},
    "respect-rules": true,
    "proxy-server-nameserver": empty ? denyDns : CN_DOH.slice(),
    "direct-nameserver": empty ? denyDns : CN_DOH.slice(),
    "direct-nameserver-follow-policy": true,
    nameserver: empty ? denyDns : OVERSEAS_DOH.slice(),
    "nameserver-policy": empty ? {{}} : policies,
  }};

  // 空订阅不信任原始规则。关闭 Fake-IP 应答和自动更新，避免误以为外网可用。
  if (empty) {{
    config["geo-auto-update"] = false;
    config.dns["enhanced-mode"] = "redir-host";
    config.dns["fake-ip-filter"] = [];
    config.rules = {js_block(empty_rules)};
  }} else {{
    config.rules = {js_block(rules)};
    if (isVerge) {{
      // Windows only. Keep DNS guards, explicit blocks, custom proxies and LAN handling.
      const ai = {json.dumps("PROCESS-PATH-REGEX," + WINDOWS_AI_PATH)};
      const remote = "(" + ai + "),(NOT,((GEOSITE,private))),(NOT,((GEOIP,private,no-resolve)))";
      const match = "AND,(" + remote + ")";
      config.rules.splice({first_direct}, 0,
        "AND,((NETWORK,UDP),(DST-PORT,443)," + remote + "),REJECT",
        match + ",PROXY", match + ",REJECT");
    }}
  }}
  if (isVerge && typeof console !== "undefined" && typeof console.log === "function") {{
    console.log(
      "[proxy-rules-hub] active rules-version=" + RULES_VERSION +
      " source=" + SOURCE_VERSION +
      " marker=" + ACTIVE_MARKER +
      " mode=" + (empty ? "empty" : "daily") +
      " nodes=" + realProxyNames.length
    );
  }}
  return config;
}}
"""

    return apply_version_metadata(script, "//", src_ver)


def build_shadowrocket_conf(cfg):
    src_ver = source_version(cfg)
    direct_lines = [f"DOMAIN-SUFFIX,{d},DIRECT" for d in cfg["direct_domains"]]
    reject_lines = [f"DOMAIN-SUFFIX,{d},REJECT" for d in cfg["reject_domains"]]
    proxy_lines = [f"DOMAIN-SUFFIX,{d},PROXY" for d in cfg["proxy_domains"]]
    inline_priv = [f"{kind},{cidr},DIRECT,no-resolve" for kind, cidr in INLINE_PRIVATE_CIDRS]

    parts = [
        "# Shadowrocket · 日常分流",
        "# 由 scripts/build.py 生成。在客户端使用配置模式，机场订阅仅用于提供首页节点。",
        "# 节点域名与已命中直连的域名使用国内 DoH。其余主备 DNS 经代理。",
        "[General]",
        f"update-url = {SHADOWROCKET_UPDATE_URL}",
        "bypass-system = false",  # Legacy clients only. Modern iOS controls system exceptions.
        "hijack-dns = *:53",
        "proxy-dns-server = " + ", ".join(BOOTSTRAP),
        "direct-dns-server = " + ", ".join(BOOTSTRAP),
        "dns-server = https://1.1.1.1/dns-query#proxy",
        "fallback-dns-server = https://8.8.8.8/dns-query#proxy",
        "ipv6 = true",
        "prefer-ipv6 = false",
        "dns-direct-system = false",
        "dns-fallback-system = false",
        "dns-direct-fallback-proxy = true",
        "udp-policy-not-supported-behaviour = REJECT",
        "private-ip-answer = false",
        "block-quic = all-proxy",
        "use-local-host-item-for-proxy = false",
        "always-real-ip = *.lan, *.local, *.arpa, captive.apple.com, time-ios.apple.com, *.pool.ntp.org, localhost.ptlogin2.qq.com, localhost.sec.qq.com, localhost.weixin.qq.com, localhost.work.weixin.qq.com",
        "",
        "[Rule]",
        *DNS_PORT_GUARD,
        f"DOMAIN,{_MARKER_PLACEHOLDER},REJECT",
    ]

    if reject_lines or proxy_lines or direct_lines:
        parts.append("")
        parts.extend(reject_lines)
        parts.extend(proxy_lines)
        parts.extend(direct_lines)

    parts.extend(f"DOMAIN-SUFFIX,{domain},PROXY" for domain in AI_SUFFIXES)
    parts.extend(
        [
            f"RULE-SET,{SHADOWROCKET_RULES_URLS['private']},DIRECT",
            f"RULE-SET,{SHADOWROCKET_RULES_URLS['ai']},PROXY",
            "",
            f"RULE-SET,{SHADOWROCKET_RULES_URLS['steam_cn']},DIRECT",
            f"RULE-SET,{SHADOWROCKET_RULES_URLS['microsoft_cn']},DIRECT",
            f"RULE-SET,{SHADOWROCKET_RULES_URLS['apple_cn']},DIRECT",
            "",
            f"RULE-SET,{SHADOWROCKET_RULES_URLS['gfw']},PROXY",
            f"DOMAIN-SET,{SHADOWROCKET_RULES_URLS['proxy_domain_set']},PROXY",
            "",
            f"DOMAIN-SET,{SHADOWROCKET_RULES_URLS['direct_domain_set']},DIRECT",
            *inline_priv,
            "GEOIP,CN,DIRECT,no-resolve",
            "",
            "IP-CIDR6,::/0,REJECT,no-resolve",
            "",
            "FINAL,PROXY",
            "",
            "[Host]",
            "localhost = 127.0.0.1",
            "",
        ]
    )
    return apply_version_metadata("\n".join(parts), "#", src_ver)


def build_version_manifest(cfg, js_text, sr_text):
    """Human-readable deterministic version summary for quick cross-device verification."""
    js_meta = extract_version_info(js_text)
    sr_meta = extract_version_info(sr_text)
    src_ver = source_version(cfg)
    return "\n".join(
        [
            "# 当前规则版本清单",
            "",
            "由 `scripts/build.py` 自动生成。用于核对 Windows（Clash Verge Rev）、Android（FlClash）与 iPhone（Shadowrocket）是否已更新并实际生效。",
            "",
            f"- **共同规则源指纹（`source-version`）**：`{src_ver}`（来自 `custom.yaml`：直连 {len(cfg['direct_domains'])} / 代理 {len(cfg['proxy_domains'])} / 屏蔽 {len(cfg['reject_domains'])}）",
            "",
            "| 客户端 | 产物文件 | `rules-version` | 运行态生效标记（客户端规则列表第 3 条） |",
            "| --- | --- | --- | --- |",
            f"| Clash Verge Rev / FlClash | `dist/clash-verge/Script.js` | `{js_meta['rules_version']}` | `{js_meta['active_marker']}` |",
            f"| Shadowrocket | `dist/shadowrocket/rules.conf` | `{sr_meta['rules_version']}` | `{sr_meta['active_marker']}` |",
            "",
            "## 如何一眼确认已更新并生效",
            "",
            "1. **核对共同规则源**：三端运行态生效标记中的 `src-xxxxxxxx` 一致，说明自定义域名列表指纹一致。",
            "2. **核对各端产物版本**：对比该端生效标记中的 `ver-xxxxxxxx`（即上表 `rules-version` 前 8 位），并结合当前策略和连接记录核对实际生效情况。正常模式与空订阅共用标记。",
            "3. **Windows 快捷核对**：运行 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\tools\\Test-VergeScriptSync.ps1`，同时比对仓库、本机全局脚本与运行中 Mihomo 内核的生效标记。",
            "",
        ]
    )


def write_output(rel_path, content):
    full = os.path.join(DIST_DIR, rel_path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    print(f"[GENERATED] dist/{rel_path} ({len(content.encode('utf-8'))} bytes)")


def main():
    cfg = parse_custom_yaml(CUSTOM_YAML)
    js_text = build_clash_verge_script(cfg)
    sr_text = build_shadowrocket_conf(cfg)
    manifest = build_version_manifest(cfg, js_text, sr_text)
    write_output("clash-verge/Script.js", js_text)
    write_output("shadowrocket/rules.conf", sr_text)
    write_output("VERSION.md", manifest)
    print("All 3-client outputs (2 configs + VERSION.md) built successfully.")


if __name__ == "__main__":
    main()
