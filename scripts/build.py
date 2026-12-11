#!/usr/bin/env python3
"""
Zero-dependency builder for proxy-rules-hub.
Reads custom.yaml and generates synchronized, routing configs for 7 ecosystems (9 files):
  1. Clash Verge Rev / Mihomo Party / FlClash -> dist/clash-verge/Script.js
  2. OpenClash (Meta) / CMFA / Mihomo YAML    -> dist/mihomo/override.yaml
  3. v2rayN / v2rayNG (Xray & sing-box)       -> dist/v2rayn/routing.json
                                              -> dist/v2rayn/dns-xray.json
                                              -> dist/v2rayn/dns-singbox.json
  4. sing-box 1.12+ (SFI / SFA / Core)        -> dist/sing-box/route.json (full dns + route)
  5. Shadowrocket (iOS)                       -> dist/shadowrocket/rules.conf
  6. Surge ([Rule] drop-in snippet)           -> dist/surge/rules-snippet.conf
  7. Loon ([Rule] + [Remote Rule] snippet)    -> dist/loon/rules-snippet.conf

Maintenance Map (where to look years from now):
  - Add/remove direct/proxy/reject domains -> edit `custom.yaml` only, then run `python scripts/build.py`
  - Change CDN mirror across all 7 clients -> edit `JSDELIVR_HOST` below (single source of truth)
  - Update an upstream rule list URL       -> edit `GEOX_URLS` / `SINGBOX_SRS_URLS` / `APPLE_RULES_URLS` below
  - Run offline anti-leak regression tests -> `python -m unittest discover -s tests -v`
"""

from hashlib import sha256
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CUSTOM_YAML = os.path.join(ROOT, "custom.yaml")
DIST_DIR = os.path.join(ROOT, "dist")

# Official jsDelivr primary CDN host (single source of truth for all 7 ecosystems;
# avoids unofficial testingcf alias WAF/403 flakes & future deprecation).
JSDELIVR_HOST = "cdn.jsdelivr.net"


def versioned(text, comment):
    """Label each generated client config with a hash of its content."""
    first, body = text.split("\n", 1)
    version = sha256(text.encode("utf-8")).hexdigest()[:12]
    return f"{first}\n{comment} rules-version: {version}\n{body}"


def jsd(path):
    return f"https://{JSDELIVR_HOST}/gh/{path}"


GEOX_URLS = {
    "geoip": jsd("MetaCubeX/meta-rules-dat@release/geoip.dat"),
    "geosite": jsd("MetaCubeX/meta-rules-dat@release/geosite.dat"),
    "mmdb": jsd("MetaCubeX/meta-rules-dat@release/country.mmdb"),
    "asn": jsd("MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb"),
}

SINGBOX_SRS_URLS = [
    ("geosite-private", jsd("MetaCubeX/meta-rules-dat@sing/geo/geosite/private.srs")),
    ("geosite-category-games@cn", jsd("MetaCubeX/meta-rules-dat@sing/geo/geosite/category-games@cn.srs")),
    ("geosite-microsoft@cn", jsd("MetaCubeX/meta-rules-dat@sing/geo/geosite/microsoft@cn.srs")),
    ("geosite-apple@cn", jsd("MetaCubeX/meta-rules-dat@sing/geo/geosite/apple@cn.srs")),
    ("geosite-category-ai-!cn", jsd("MetaCubeX/meta-rules-dat@sing/geo/geosite/category-ai-!cn.srs")),
    ("geosite-gfw", jsd("MetaCubeX/meta-rules-dat@sing/geo/geosite/gfw.srs")),
    ("geosite-geolocation-!cn", jsd("MetaCubeX/meta-rules-dat@sing/geo/geosite/geolocation-!cn.srs")),
    ("geosite-cn", jsd("MetaCubeX/meta-rules-dat@sing/geo/geosite/cn.srs")),
    ("geoip-cn", jsd("MetaCubeX/meta-rules-dat@sing/geo/geoip/cn.srs")),
]

APPLE_RULES_URLS = {
    "private": jsd("Loyalsoldier/surge-rules@release/ruleset/private.txt"),
    "steam_cn": jsd("MetaCubeX/meta-rules-dat@meta/geo/geosite/classical/steam@cn.list"),
    "microsoft_cn": jsd("MetaCubeX/meta-rules-dat@meta/geo/geosite/classical/microsoft@cn.list"),
    "apple_cn": jsd("MetaCubeX/meta-rules-dat@meta/geo/geosite/classical/apple@cn.list"),
    "ai": jsd("Repcz/Tool@X/Surge/Rules/AI.list"),
    "gfw": jsd("Loyalsoldier/surge-rules@release/ruleset/gfw.txt"),
    "proxy_domain_set": jsd("Loyalsoldier/surge-rules@release/proxy.txt"),
    "proxy_ruleset": jsd("Loyalsoldier/surge-rules@release/ruleset/proxy.txt"),
    "direct_domain_set": jsd("Loyalsoldier/surge-rules@release/direct.txt"),
    "direct_ruleset": jsd("Loyalsoldier/surge-rules@release/ruleset/direct.txt"),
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


def parse_custom_yaml(path):
    """Minimal, strict stdlib parser for custom.yaml with domain sanitization & validation."""
    cfg = {
        "direct_domains": [],
        "proxy_domains": [],
        "reject_domains": [],
    }
    current_key = None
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
                current_key = key
                continue
            if line.startswith("-") and current_key is not None:
                val = line[1:].strip().strip('"').strip("'").lower()
                # Strip accidental leading ., +., *. so generated rules never break Mihomo/Xray
                val = re.sub(r"^(\+\.|\*\.|\.)+", "", val)
                if not val:
                    continue
                if not VALID_DOMAIN_RE.match(val):
                    raise ValueError(f"Invalid domain in custom.yaml:{line_no}: {raw_line.rstrip()}")
                if val not in cfg[current_key]:
                    cfg[current_key].append(val)
                continue
            raise ValueError(f"Invalid line in custom.yaml:{line_no}: {raw_line.rstrip()}")
    # Detect cross-list domain conflicts (e.g. same domain in both direct_domains and proxy_domains)
    lists = [
        ("direct_domains", set(cfg["direct_domains"])),
        ("proxy_domains", set(cfg["proxy_domains"])),
        ("reject_domains", set(cfg["reject_domains"])),
    ]
    for i in range(len(lists)):
        for j in range(i + 1, len(lists)):
            overlap = sorted(lists[i][1] & lists[j][1])
            if overlap:
                raise ValueError(
                    f"Conflicting domain(s) in both {lists[i][0]} and {lists[j][0]}: {', '.join(overlap)}"
                )
    return cfg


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


# Explicit pins protect common AI services even if a GeoSite update drops an entry.
AI_SUFFIXES = (
    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
    "claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com",
    "gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com",
    "antigravity.google", "daily-cloudcode-pa.googleapis.com",
)
BOOTSTRAP = ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"]
CN_DOH = [url + "#DIRECT" for url in BOOTSTRAP]
REMOTE_DOH = ["https://1.1.1.1/dns-query#PROXY", "https://8.8.8.8/dns-query#PROXY"]
AI_GROUP = "AI 专用"
INFO_NODE_PATTERN = '剩余流量|流量剩余|已用流量|重置流量|流量重置|套餐流量|剩余|到期|过期|套餐|官网|网址|重置剩余|更新订阅|请更新|订阅|公告|通知|维护|群组|频道|客服|邀请|返利|失联|expire|traffic\\s*reset|reset\\s*in'
AI_BLOCKED_STRICT_PATTERN = '香港|澳门|俄罗斯|中国|回国|北京|上海|深圳|广州|成都|白俄|伊朗|朝鲜|🇭🇰|🇲🇴|🇷🇺|🇨🇳|🇧🇾|🇮🇷|🇰🇵|(?:^|[^A-Za-z])(?:LED|BY)(?:[^A-Za-z]|$)|(?:^|[^A-Za-z])SHA(?:[^A-Za-z0-9]|0[0-9]|$)'
AI_BLOCKED_EN_PATTERN = 'hong\\s*kong|macau|macao|russia|moscow|beijing|shanghai|shenzhen|guangzhou|china|belarus|iran|north\\s*korea|(?:^|[^A-Za-z])(?:ru|mo|ir|kp|hk|hkg|hkt|hkbn|mfm|mow|svo|pek|pkx|pvg|szx|ctu)(?:[^A-Za-z]|$)|(?:^|[^A-Za-z])cn(?:[^A-Za-z2]|$)'
PROVIDER_EXCLUDE_TYPE = 'Direct|Reject|RejectDrop|Compatible|Pass|PassRule|Rematch'
DNS_PORT_GUARD = ["DST-PORT,853,REJECT", "DST-PORT,53,REJECT"]


def mihomo_rules(cfg, ai_target="PROXY"):
    # Mihomo skips unsupported UDP adapters. Fail at the SAME match before
    # a less specific domain, CN IP or the core's implicit DIRECT can win.
    # TUN hands intercepted DNS to the internal resolver before route lookup.
    # If a client only hijacks UDP, an ordinary TCP/53 flow must not fall through.
    rules = DNS_PORT_GUARD.copy()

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
        guarded(f"DOMAIN-SUFFIX,{domain}", ai_target)
    guarded("GEOSITE,category-ai-!cn", ai_target)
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


def dns_policies(cfg, ai_target="PROXY"):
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
    ai_doh = [url.replace("#PROXY", "#" + ai_target) for url in REMOTE_DOH]
    suffixes(AI_SUFFIXES, ai_doh)
    policies["geosite:category-ai-!cn"] = ai_doh
    policies["geosite:category-games@cn,microsoft@cn,apple@cn"] = CN_DOH
    policies["geosite:gfw,geolocation-!cn"] = REMOTE_DOH
    policies["geosite:cn"] = CN_DOH
    return policies


def build_clash_verge_script(cfg):
    policies = dns_policies(cfg, AI_GROUP)
    rules = mihomo_rules(cfg, AI_GROUP)
    fake_ip_filter = get_fake_ip_filter(cfg)
    # This branch must work even on a fresh device with no Geo databases.
    empty_rules = DNS_PORT_GUARD + [
        f"DOMAIN-SUFFIX,{domain},REJECT" for domain in cfg["reject_domains"] + cfg["proxy_domains"]
    ] + [
        f"{kind},{net},DIRECT,no-resolve" for kind, net in INLINE_PRIVATE_CIDRS
    ] + ["MATCH,REJECT"]

    def js_block(value):
        return json.dumps(value, ensure_ascii=False, indent=2).replace("\n", "\n  ")

    script = f"""// Clash Verge Rev / Mihomo Party / FlClash · 日常分流
// 由 scripts/build.py 生成。保持 Rule 模式并开启 TUN。全局模式会跳过分流规则。
const INFO_NODE_PATTERN =
  {json.dumps(INFO_NODE_PATTERN, ensure_ascii=False)};
const INFO_NODE_REGEX = new RegExp(INFO_NODE_PATTERN, "i");

// OpenAI / Claude / Gemini / Meta Muse 等主流 AI 封锁地区（港澳俄中白俄伊朗朝鲜）
// 1) 易与英文单词混淆的 LED 和 BY 仅匹配大写；SHA 排除 SHA256/SHA512；移除 CAN 防止误杀加拿大节点
const AI_BLOCKED_STRICT_PATTERN =
  {json.dumps(AI_BLOCKED_STRICT_PATTERN, ensure_ascii=False)};
// 2) 无英文歧义的英文地名、机场三字码、运营商码与 CN（排除 CN2 优质线路）不区分大小写，防止 hk-01 / hkg-01 / cn-01 等小写节点漏网
const AI_BLOCKED_EN_PATTERN =
  {json.dumps(AI_BLOCKED_EN_PATTERN, ensure_ascii=False)};
const AI_BLOCKED_REGION_STRICT = new RegExp(AI_BLOCKED_STRICT_PATTERN);
const AI_BLOCKED_REGION_EN = new RegExp(AI_BLOCKED_EN_PATTERN, "i");

// 给 proxy-providers 策略组使用的 Mihomo Go RE2 exclude-filter（严格大写段用 (?-i:...)，防误杀 "by"/"led" 等小写词）
const PROVIDER_INFO_EXCLUDE = "(?i:" + INFO_NODE_PATTERN + ")";
const PROVIDER_AI_EXCLUDE =
  "(?i:" + INFO_NODE_PATTERN + "|" + AI_BLOCKED_EN_PATTERN + ")|(?-i:" + AI_BLOCKED_STRICT_PATTERN + ")";
const PROVIDER_EXCLUDE_TYPE = {json.dumps(PROVIDER_EXCLUDE_TYPE, ensure_ascii=False)};
const CN_DOH = {json.dumps(CN_DOH)};
const OVERSEAS_DOH = {json.dumps(REMOTE_DOH)};

const TEST_URL = "https://www.gstatic.com/generate_204";

function isAiBlockedRegion(name) {{
  return AI_BLOCKED_REGION_STRICT.test(name) || AI_BLOCKED_REGION_EN.test(name);
}}

function validNode(p) {{
  if (!p || typeof p.name !== "string" || !p.name.trim() || INFO_NODE_REGEX.test(p.name)) return false;
  if (/^(DIRECT|REJECT|REJECT-DROP|COMPATIBLE|PASS|PASS-RULE|GLOBAL|PROXY|AI 专用|故障转移|最低延迟)$/i.test(p.name.trim())) return false;
  const type = typeof p.type === "string" ? p.type.trim() : "";
  return !!type && !/^(direct|reject|reject-drop|compatible|pass|pass-rule|rematch)$/i.test(type);
}}

function uniqueList(arr) {{
  const seen = Object.create(null);
  const out = [];
  for (let i = 0; i < arr.length; i++) {{
    const item = arr[i];
    if (item && !seen[item]) {{
      seen[item] = true;
      out.push(item);
    }}
  }}
  return out;
}}

// Preserve the first label and give later collisions a free label. Reserve the
// original labels first so e.g. a real "SG [2]" keeps its existing identity.
function subscriptionNodes(nodes) {{
  const valid = (Array.isArray(nodes) ? nodes : []).filter(validNode);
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

function main(config, profileName) {{
  if (!config || typeof config !== "object" || Array.isArray(config)) config = {{}};
  config.proxies = subscriptionNodes(config.proxies);
  const realProxyNames = config.proxies.map(function (p) {{ return p.name; }});
  const providers = config["proxy-providers"];
  const providerNames = providers && typeof providers === "object" && !Array.isArray(providers)
    ? Object.keys(providers).filter(function (name) {{
        const p = providers[name];
        if (name === "__proto__" || !p || !/^(http|file|inline)$/.test(p.type)) return false;
        if (p.type === "inline") {{
          p.payload = subscriptionNodes(p.payload);
          return p.payload.length > 0;
        }}
        return p.type === "http" ? !!p.url : !!p.path;
      }}) : [];
  const cleanProviders = {{}};
  providerNames.forEach(function (n) {{ cleanProviders[n] = providers[n]; }});
  config["proxy-providers"] = cleanProviders;
  const empty = !realProxyNames.length && !providerNames.length;
  if (empty && typeof console !== "undefined" && typeof console.warn === "function") {{
    console.warn("订阅无有效节点，已阻止外网。请检查订阅。");
  }}

  // 2. 自适应构建极简策略组（1 节点 / 2+ 自建节点 / 多地区含港俄机场 / proxy-providers 订阅）
  const proxyGroups = [];
  const hasProviders = providerNames.length > 0;
  const hasMultipleNodes = realProxyNames.length > 1 || hasProviders;

  const aiSafeNames = realProxyNames.filter(function (n) {{
    return !isAiBlockedRegion(n);
  }});

  // 主入口策略组：固定命名为 PROXY（与 DNS #PROXY 完全对齐，换任何节点永不失效；不含 DIRECT 防误触直连）
  const mainGroupProxies = [];
  if (hasMultipleNodes) {{
    mainGroupProxies.push("故障转移");
    mainGroupProxies.push("最低延迟");
  }}
  for (let i = 0; i < realProxyNames.length; i++) {{
    mainGroupProxies.push(realProxyNames[i]);
  }}

  const mainGroup = {{
    name: "PROXY",
    type: "select",
    proxies: empty ? ["REJECT"] : mainGroupProxies,
    "empty-fallback": "REJECT",
  }};
  if (hasProviders) {{
    mainGroup.use = providerNames;
    mainGroup["exclude-filter"] = PROVIDER_INFO_EXCLUDE;
    mainGroup["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
  }}
  proxyGroups.push(mainGroup);

  // AI 始终使用独立选择器。没有合格节点时只允许 REJECT，不跟随普通故障转移。
  const aiGroup = {{ name: "AI 专用", type: "select", "empty-fallback": "REJECT" }};
  if (aiSafeNames.length) aiGroup.proxies = aiSafeNames;
  if (hasProviders) {{
    aiGroup.use = providerNames;
    aiGroup["exclude-filter"] = PROVIDER_AI_EXCLUDE;
    aiGroup["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
  }} else if (!aiSafeNames.length) {{
    aiGroup.proxies = ["REJECT"];
  }}
  proxyGroups.push(aiGroup);

  // 多节点配置：自动生成故障转移 + 最低延迟测速（统一 empty-fallback: REJECT 防空载回落 COMPATIBLE/DIRECT）
  if (hasMultipleNodes) {{
    const fallbackGroup = {{
      name: "故障转移",
      type: "fallback",
      url: TEST_URL,
      interval: 120,
      lazy: true,
      "empty-fallback": "REJECT",
    }};
    const urlTestGroup = {{
      name: "最低延迟",
      type: "url-test",
      url: TEST_URL,
      interval: 300,
      tolerance: 50,
      lazy: true,
      "empty-fallback": "REJECT",
    }};
    if (realProxyNames.length > 0) {{
      fallbackGroup.proxies = realProxyNames.slice();
      urlTestGroup.proxies = realProxyNames.slice();
    }}
    if (hasProviders) {{
      fallbackGroup.use = providerNames;
      fallbackGroup["exclude-filter"] = PROVIDER_INFO_EXCLUDE;
      fallbackGroup["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
      urlTestGroup.use = providerNames;
      urlTestGroup["exclude-filter"] = PROVIDER_INFO_EXCLUDE;
      urlTestGroup["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
    }}
    proxyGroups.push(fallbackGroup);
    proxyGroups.push(urlTestGroup);
  }}

  // 显式定义 GLOBAL 策略组（位于所有自定义组之后）：
  // 1) 将 PROXY 置顶且不含 DIRECT，解决切到 Global（全局）模式时 Mihomo 默认把 DIRECT 排第一导致全局直连的问题；
  // 2) 按顺序列出全部自定义策略组与真实节点/provider，确保 Clash Verge Rev / MetaCubeXD 等面板完整展示且排序稳定。
  const globalGroupProxies = proxyGroups.map(function (g) {{
    return g.name;
  }});
  for (let i = 0; i < realProxyNames.length; i++) {{
    globalGroupProxies.push(realProxyNames[i]);
  }}
  const globalGroup = {{
    name: "GLOBAL",
    type: "select",
    proxies: uniqueList(globalGroupProxies),
    "empty-fallback": "REJECT",
  }};
  if (hasProviders) {{
    globalGroup.use = providerNames;
    globalGroup["exclude-filter"] = PROVIDER_INFO_EXCLUDE;
    globalGroup["exclude-type"] = PROVIDER_EXCLUDE_TYPE;
  }}
  proxyGroups.push(globalGroup);

  config["proxy-groups"] = proxyGroups;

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

  // 只保留设备参数。订阅的路由白名单、排除项、UID/应用过滤等不能绕过 TUN。
  const origTun = config.tun && typeof config.tun === "object" ? config.tun : {{}};
  const tunConfig = {{ enable: true, "route-exclude-address": [] }};
  if (typeof origTun.device === "string" && origTun.device.trim()) tunConfig.device = origTun.device;
  if (typeof origTun.mtu === "number" && origTun.mtu > 0) tunConfig.mtu = origTun.mtu;
  if (Object.prototype.hasOwnProperty.call(origTun, "dns-mode")) {{
    tunConfig["dns-mode"] = origTun["dns-mode"] === "hijack" ? "hijack" : "";
  }}
  tunConfig.stack = "mixed";
  tunConfig["inet4-address"] = ["198.18.0.1/30"];
  tunConfig["inet6-address"] = ["fdfe:dcba:9876::1/126"];
  tunConfig["auto-route"] = true;
  tunConfig["auto-detect-interface"] = true;
  tunConfig["strict-route"] = true;
  tunConfig["dns-hijack"] = ["any:53", "tcp://any:53"];
  config["tun"] = tunConfig;

  // 订阅不能指定引导 DNS、ECS、hosts 或旁路入站。私有节点请在可信本地配置中单独设置。
  ["hosts", "rule-providers", "sub-rules", "listeners", "tunnels"].forEach(function (k) {{
    delete config[k];
  }});
  config["allow-lan"] = false;
  const policies = {js_block(policies)};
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
  }}
  return config;
}}
"""


    return versioned(script, "//")


def build_mihomo_override_yaml(cfg):
    """Merge the isolated AI group alongside the caller's PROXY group."""
    ai_filter = f"(?i:{INFO_NODE_PATTERN}|{AI_BLOCKED_EN_PATTERN})|(?-i:{AI_BLOCKED_STRICT_PATTERN})"
    fake_ip_filter = get_fake_ip_filter(cfg)
    lines = [
        "# 模式：日常分流",
        "# Mihomo / OpenClash (Meta) / Clash Meta for Android (CMFA) 纯 YAML 规则覆写模板",
        "# 由 proxy-rules-hub/scripts/build.py 自动生成，请勿直接手改，需调整自定义域名请修改 custom.yaml",
        "# 注意：本文件面向 Go Mihomo 内核（不适用于闭源 Stash）；主代理策略组名称严格区分大小写，需为 PROXY。",
        "# 替换完整 dns 和 rules 段。将 AI 专用组与现有 PROXY 组合并，勿覆盖 PROXY。",
        "",
        "mode: rule",
        "ipv6: true",
        "geodata-mode: true",
        "geo-auto-update: true",
        "geo-update-interval: 24",
        "geox-url:",
        f'  geoip: "{GEOX_URLS["geoip"]}"',
        f'  geosite: "{GEOX_URLS["geosite"]}"',
        f'  mmdb: "{GEOX_URLS["mmdb"]}"',
        f'  asn: "{GEOX_URLS["asn"]}"',
        "profile:",
        "  store-selected: true",
        "  store-fake-ip: true",
        "",
        "proxy-groups:",
        f"  - name: {AI_GROUP}",
        "    type: select",
        "    include-all: true",
        "    empty-fallback: REJECT",
        f"    exclude-filter: {json.dumps(ai_filter, ensure_ascii=False)}",
        f"    exclude-type: {PROVIDER_EXCLUDE_TYPE}",
        "",
        "sniffer:",
        "  enable: true",
        "  force-dns-mapping: true",
        "  parse-pure-ip: true",
        "  override-destination: true",
        "  sniff:",
        "    HTTP:",
        '      ports: [80, "8080-8880"]',
        "    TLS:",
        "      ports: [443, 8443]",
        "    QUIC:",
        "      ports: [443, 8443]",
        "  skip-domain:",
        '    - "+.io.mi.com"',
        '    - "dlg.io.mi.com"',
        '    - "+.push.apple.com"',
        '    - "ssh.github.com"',
        "",
        "dns:",
        "  enable: true",
        "  ipv6: false",
        "  use-hosts: false",
        "  use-system-hosts: false",
        "  enhanced-mode: fake-ip",
        "  fake-ip-range: 198.18.0.1/16",
        "  fake-ip-filter-mode: rule",
        "  fake-ip-filter:" + ("" if fake_ip_filter else " []"),
        *(f"    - {json.dumps(item)}" for item in fake_ip_filter),
        "  default-nameserver: " + json.dumps(BOOTSTRAP),
        "  respect-rules: true",
        "  proxy-server-nameserver: " + json.dumps(CN_DOH),
        "  direct-nameserver: " + json.dumps(CN_DOH),
        "  direct-nameserver-follow-policy: true",
        "  nameserver: " + json.dumps(REMOTE_DOH),
        "  nameserver-policy:",
    ]
    for key, servers in dns_policies(cfg, AI_GROUP).items():
        lines.append(f"    {json.dumps(key)}:")
        lines.extend(f"      - {json.dumps(server)}" for server in servers)
    lines.extend(["", "rules:"])
    lines.extend("  - " + rule for rule in mihomo_rules(cfg, AI_GROUP))
    return "\n".join(lines) + "\n"


def build_v2rayn_routing(cfg):
    """v2rayN / v2rayNG routing array.
    IMPORTANT: Intentionally omits a trailing port: 0-65535 catch-all rule!
    Under IPIfNonMatch (both Xray & sing-box), a port 0-65535 rule intercepts pass-1 before geoip:cn can run.
    Omitting it lets Xray default to outbounds[0] (proxy), balancer use BuildFinalRule(), and sing-box use route.final=proxy.
    """
    direct_extra = [f"domain:{d}" for d in cfg["direct_domains"]]
    proxy_extra = [f"domain:{d}" for d in cfg["proxy_domains"]]
    reject_extra = [f"domain:{d}" for d in cfg["reject_domains"]]

    overseas_geosites = [
        "geosite:category-ai-!cn",
        "geosite:gfw",
        "geosite:geolocation-!cn",
    ]

    rules = [
        {
            "type": "field",
            "outboundTag": "direct",
            "domain": ["geosite:private"],
            "enabled": True,
            "remarks": "1. 局域网与私有域名直连",
        },
        {
            "type": "field",
            "outboundTag": "direct",
            "ip": ["geoip:private"],
            "enabled": True,
            "remarks": "2. 局域网与私有 IP 直连",
        },
    ]

    if reject_extra:
        rules.append(
            {
                "type": "field",
                "outboundTag": "block",
                "domain": reject_extra,
                "enabled": True,
                "remarks": "2a. 自定义屏蔽域名（高于 @cn）",
            }
        )
    if proxy_extra:
        rules.append(
            {
                "type": "field",
                "outboundTag": "proxy",
                "domain": proxy_extra,
                "enabled": True,
                "remarks": "2b. 自定义代理域名（高于 @cn，覆盖 Steam 创意工坊 / Apple AI / .ms 等）",
            }
        )
    if direct_extra:
        rules.append(
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": direct_extra,
                "enabled": True,
                "remarks": "2c. 自定义直连域名（Captive 联网探测与国内小众 PCDN）",
            }
        )

    rules.extend(
        [
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": [
                    "geosite:category-games@cn",
                    "geosite:microsoft@cn",
                    "geosite:apple@cn",
                ],
                "enabled": True,
                "remarks": "3. 微软/苹果/Steam 国内 CDN 直连",
            },
            {
                "type": "field",
                "outboundTag": "block",
                "network": "udp",
                "port": "443",
                "domain": overseas_geosites,
                "enabled": True,
                "remarks": "4. 拦截海外 QUIC (UDP 443) 回退 TCP（保留国内 QUIC）",
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "domain": overseas_geosites,
                "enabled": True,
                "remarks": "5. 海外 AI / GFW / 非中国域名优先走代理（位于 cn 之前）",
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "domain": ["geosite:cn"],
                "enabled": True,
                "remarks": "6. 国内域名直连",
            },
            {
                "type": "field",
                "outboundTag": "direct",
                "ip": ["geoip:cn"],
                "enabled": True,
                "remarks": "7. 国内 IP 直连（未命中域名默认走 proxy，绝不加 port 0-65535 避免废掉 geoip:cn）",
            },
        ]
    )

    return json.dumps(rules, ensure_ascii=False, indent=2) + "\n"


def build_v2rayn_dns_xray(cfg):
    """Zero-DNS-leak Xray DNS config verified against XTLS/Xray-core/app/dns/dns.go (sortClients L309-355).
    - Every domain-scoped server has skipFallback=True so unknown domains (e.g. ip.net.coffee) ONLY query trailing 1.1.1.1 / 8.8.8.8.
    - Private/captive, overseas (paired 1.1.1.1 + 8.8.8.8), and @cn servers terminate with finalQuery=True so overlapping domains NEVER touch 223.5.5.5.
    - disableFallbackIfMatch is intentionally False so geosite:cn (expectedIPs: geoip:cn, NO finalQuery) can cleanly fall back to 1.1.1.1 / 8.8.8.8 on non-CN IPs instead of failing with ErrEmptyResponse.
    """
    captive_domains, other_direct_domains = split_direct_domains(cfg)
    captive_extra = [f"domain:{d}" for d in captive_domains]
    other_direct_extra = [f"domain:{d}" for d in other_direct_domains]
    proxy_extra = [f"domain:{d}" for d in cfg["proxy_domains"]]
    overseas_domains = proxy_extra + [
        "geosite:category-ai-!cn",
        "geosite:gfw",
        "geosite:geolocation-!cn",
    ]

    doc = {
        "queryStrategy": "UseIPv4",
        "disableFallbackIfMatch": False,
        "servers": [
            {
                "address": "localhost",
                "domains": ["geosite:private"] + captive_extra,
                "skipFallback": True,
                "finalQuery": True,
            },
            {
                "address": "https://1.1.1.1/dns-query",
                "domains": overseas_domains,
                "skipFallback": True,
            },
            {
                "address": "https://8.8.8.8/dns-query",
                "domains": overseas_domains,
                "skipFallback": True,
                "finalQuery": True,
            },
            {
                "address": "https+local://223.5.5.5/dns-query",
                "domains": [
                    "geosite:category-games@cn",
                    "geosite:microsoft@cn",
                    "geosite:apple@cn",
                ] + other_direct_extra,
                "skipFallback": True,
            },
            {
                "address": "https+local://1.12.12.12/dns-query",
                "domains": [
                    "geosite:category-games@cn",
                    "geosite:microsoft@cn",
                    "geosite:apple@cn",
                ] + other_direct_extra,
                "skipFallback": True,
                "finalQuery": True,
            },
            {
                "address": "https+local://223.5.5.5/dns-query",
                "domains": ["geosite:cn"],
                "expectedIPs": ["geoip:cn"],
                "skipFallback": True,
            },
            {
                "address": "https+local://1.12.12.12/dns-query",
                "domains": ["geosite:cn"],
                "expectedIPs": ["geoip:cn"],
                "skipFallback": True,
            },
            "https://1.1.1.1/dns-query",
            "https://8.8.8.8/dns-query",
        ],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def build_singbox_dns_obj(cfg):
    """Shared zero-DNS-leak sing-box 1.12+/1.14+ DNS block.
    - No detour: "direct" (avoids fatal 'detour to an empty direct outbound makes no sense' in 1.12+)
    - No deprecated independent_cache
    - Blocks Type 65 HTTPS & Type 64 SVCB ipv6hint via predefined NOERROR using numeric [65, 64]
      (required by v2rayN Rule4Sbox.query_type: List<int>? AND natively accepted by sing-box DNSQueryType)
    - Always emits rule_set as JSON arrays (required by v2rayN Rule4Sbox.rule_set: List<string>?)
    - Dedicated dns-local ONLY for geosite-private + captive portals
    - Exact v2rayN-compatible @cn tag names
    """
    captive_domains, other_direct_domains = split_direct_domains(cfg)
    proxy_domains = cfg["proxy_domains"]
    reject_domains = cfg["reject_domains"]

    dns_rules = [
        {
            "query_type": [65, 64],
            "action": "predefined",
            "rcode": "NOERROR",
        },
        {
            "rule_set": ["geosite-private"],
            "server": "dns-local",
        },
    ]
    if captive_domains:
        dns_rules.append({"domain_suffix": captive_domains, "server": "dns-local"})

    if reject_domains:
        dns_rules.append({"domain_suffix": reject_domains, "action": "reject"})

    if proxy_domains:
        dns_rules.append({"domain_suffix": proxy_domains, "server": "dns-remote"})

    if other_direct_domains:
        dns_rules.append({"domain_suffix": other_direct_domains, "server": "dns-direct"})

    dns_rules.extend(
        [
            {
                "rule_set": [
                    "geosite-category-games@cn",
                    "geosite-microsoft@cn",
                    "geosite-apple@cn",
                ],
                "server": "dns-direct",
            },
            {
                "rule_set": [
                    "geosite-category-ai-!cn",
                    "geosite-gfw",
                    "geosite-geolocation-!cn",
                ],
                "server": "dns-remote",
            },
            {
                "rule_set": ["geosite-cn"],
                "server": "dns-direct",
            },
        ]
    )

    return {
        "servers": [
            {
                "tag": "dns-remote",
                "type": "https",
                "server": "1.1.1.1",
                "server_port": 443,
                "detour": "proxy",
            },
            {
                "tag": "dns-direct",
                "type": "https",
                "server": "223.5.5.5",
                "server_port": 443,
            },
            {
                "tag": "dns-local",
                "type": "local",
            },
        ],
        "rules": dns_rules,
        "final": "dns-remote",
        "strategy": "ipv4_only",
    }


def build_v2rayn_dns_singbox(cfg):
    """Zero-DNS-leak sing-box 1.12+ DNS snippet for v2rayN (Settings -> DNS Settings -> sing-box)."""
    return json.dumps(build_singbox_dns_obj(cfg), ensure_ascii=False, indent=2) + "\n"


def build_singbox_full_dns_route(cfg):
    """Complete zero-DNS-leak sing-box 1.12+/1.14+ dns + route config with binary .srs rule_sets."""
    direct_domains = cfg["direct_domains"]
    proxy_domains = cfg["proxy_domains"]
    reject_domains = cfg["reject_domains"]

    rules = [
        {"action": "sniff"},
        {
            "type": "logical",
            "mode": "or",
            "rules": [{"protocol": "dns"}, {"port": 53}],
            "action": "hijack-dns",
        },
        {"ip_is_private": True, "outbound": "direct"},
        {"rule_set": ["geosite-private"], "outbound": "direct"},
    ]

    # [2] User custom rules ABOVE @cn
    if reject_domains:
        rules.append({"domain_suffix": reject_domains, "action": "reject"})
    if proxy_domains:
        rules.append({"domain_suffix": proxy_domains, "outbound": "proxy"})
    if direct_domains:
        rules.append({"domain_suffix": direct_domains, "outbound": "direct"})

    # [3] @cn overseas-giant China CDNs
    rules.append(
        {
            "rule_set": [
                "geosite-category-games@cn",
                "geosite-microsoft@cn",
                "geosite-apple@cn",
            ],
            "outbound": "direct",
        }
    )

    # [4] Surgical QUIC-only reject for overseas geosites (never breaks DTLS SSL-VPN / TURN / domestic QUIC)
    rules.extend(
        [
            {
                "protocol": "quic",
                "rule_set": [
                    "geosite-category-ai-!cn",
                    "geosite-gfw",
                    "geosite-geolocation-!cn",
                ],
                "action": "reject",
            },
            {
                "rule_set": [
                    "geosite-category-ai-!cn",
                    "geosite-gfw",
                    "geosite-geolocation-!cn",
                ],
                "outbound": "proxy",
            },
            # [5] Domestic domains -> resolve unknown via dns-remote (ipv4_only, 0 leak) -> domestic IPs (v4+v6) -> block remaining overseas raw IPv6 & QUIC -> final proxy
            {"rule_set": ["geosite-cn"], "outbound": "direct"},
            {"action": "resolve", "strategy": "ipv4_only"},
            {"rule_set": ["geoip-cn"], "outbound": "direct"},
            {"ip_cidr": ["::/0"], "action": "reject"},
            {"protocol": "quic", "action": "reject"},
        ]
    )

    rule_sets = SINGBOX_SRS_URLS

    doc = {
        "dns": build_singbox_dns_obj(cfg),
        "route": {
            "default_domain_resolver": "dns-direct",
            "auto_detect_interface": True,
            "final": "proxy",
            "rules": rules,
            "rule_set": [
                {
                    "type": "remote",
                    "tag": tag,
                    "format": "binary",
                    "url": url,
                    "update_interval": "1d",
                }
                for tag, url in rule_sets
            ],
        },
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def _build_surge_style_rules(cfg, final_line, include_overseas_quic_reject=False, shadowrocket=False):
    direct_lines = [f"DOMAIN-SUFFIX,{d},DIRECT" for d in cfg["direct_domains"]]
    reject_lines = [f"DOMAIN-SUFFIX,{d},REJECT" for d in cfg["reject_domains"]]
    proxy_lines = [f"DOMAIN-SUFFIX,{d},PROXY" for d in cfg["proxy_domains"]]
    inline_priv = [f"{kind},{cidr},DIRECT,no-resolve" for kind, cidr in INLINE_PRIVATE_CIDRS]

    private_lines = [
        "# [1] 局域网与私有地址直连（全部显式内联 no-resolve）",
        f"RULE-SET,{APPLE_RULES_URLS['private']},DIRECT",
    ]
    lines = ["[Rule]"]
    lines.extend(DNS_PORT_GUARD if shadowrocket else private_lines + inline_priv)

    if reject_lines or proxy_lines or direct_lines:
        lines.append("")
        lines.append("# [2] 用户自定义规则（来自 custom.yaml，优先级高于 @cn，覆盖 Steam 创意工坊 / Apple AI / .ms / 字节火山视频域等）")
        lines.extend(reject_lines)
        lines.extend(proxy_lines)
        lines.extend(direct_lines)

    ai_rule = f"RULE-SET,{APPLE_RULES_URLS['ai']},PROXY"
    if shadowrocket:
        lines.extend(f"DOMAIN-SUFFIX,{domain},PROXY" for domain in AI_SUFFIXES)
        lines.extend(private_lines)
        lines.append(ai_rule)

    lines.extend(
        [
            "",
            "# [3] 微软 / 苹果 / Steam 等海外大厂的国内专属 CDN 直连（全量日更 MetaCubeX 源，位于自定义规则之后，0 DOMAIN-REGEX、0 隐藏 IP 规则）",
            f"RULE-SET,{APPLE_RULES_URLS['steam_cn']},DIRECT",
            f"RULE-SET,{APPLE_RULES_URLS['microsoft_cn']},DIRECT",
            f"RULE-SET,{APPLE_RULES_URLS['apple_cn']},DIRECT",
            "",
            "# [4] 海外 AI / GFW / 非中国域名优先（0 DOMAIN-REGEX 原生 Surge 语法；已实测 gfw.txt 含 135 条 proxy.txt 未收录域名故保留）",
            *([] if shadowrocket else [ai_rule]),
            f"RULE-SET,{APPLE_RULES_URLS['gfw']},PROXY",
            f"DOMAIN-SET,{APPLE_RULES_URLS['proxy_domain_set']},PROXY",
            "",
            "# [5] 国内域名（低内存 DOMAIN-SET）& 国内 IP 直连（含国内视频 PCDN/HTTPDNS 裸 IPv6；no-resolve 防止未知海外域名触发本地 DNS 泄露）",
            f"DOMAIN-SET,{APPLE_RULES_URLS['direct_domain_set']},DIRECT",
            *(inline_priv if shadowrocket else []),
            "GEOIP,CN,DIRECT,no-resolve",
            "",
            "# [5b] 拦截剩余海外裸 IPv6（位于 GEOIP,CN 之后：放行国内 IPv6 直连，同时 100% 封堵海外 5G 双栈旁路泄露）",
            "IP-CIDR6,::/0,REJECT,no-resolve",
        ]
    )
    if include_overseas_quic_reject:
        lines.extend(
            [
                "",
                "# [5c] 拦截剩余未知海外流量的 QUIC (UDP 443) 强制回退 TCP（已知海外流量请在 [General] 配合 block-quic = all-proxy）",
                "AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP",
            ]
        )
    lines.extend(
        [
            "",
            "# [6] 最终兜底全部走代理（由远端节点解析 DNS，彻底杜绝本地 DNS 泄露）",
            final_line,
        ]
    )
    return lines


def build_shadowrocket_conf(cfg):
    # Supported DNS-over-PROXY fragments, with independent node bootstrap to avoid a loop.
    parts = [
        "# Shadowrocket · 日常分流",
        "# 由 scripts/build.py 生成。在客户端使用配置模式，并选择可信节点。",
        "# 节点域名与已命中直连的域名使用国内 DoH。其余主备 DNS 经代理。",
        "[General]",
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
    ]
    parts.extend(["always-real-ip = *.lan, *.local, *.arpa", ""])
    rules = _build_surge_style_rules(cfg, "FINAL,PROXY", shadowrocket=True)
    parts.extend(line for line in rules if not line.startswith("#"))
    parts.extend(["", "[Host]", "localhost = 127.0.0.1", ""])
    return versioned("\n".join(parts), "#")


def build_surge_snippet(cfg):
    parts = [
        "# Surge 专用 [Rule] 规则段（0 DNS / 0 IPv6 泄露加固版，直接替换你 Surge 配置中的 [Rule] 区）",
        "# 由 proxy-rules-hub/scripts/build.py 自动生成，请勿直接手改，需调整自定义域名请修改 custom.yaml",
        "# 说明：主策略组名需为 PROXY；推荐在 Surge 5 [General] 中启用（DoH 必须写在 encrypted-dns-server，dns-server 仅填传统 IP DNS）：",
        "#   dns-server = 223.5.5.5, 119.29.29.29",
        "#   encrypted-dns-server = https://223.5.5.5/dns-query, https://1.12.12.12/dns-query",
        "#   ipv6 = true",
        "#   block-quic = all-proxy",
        "",
    ]
    parts.extend(_build_surge_style_rules(cfg, "FINAL,PROXY,dns-failed", include_overseas_quic_reject=True))
    parts.append("")
    return "\n".join(parts)


def build_loon_snippet(cfg):
    """Loon-native [Remote Rule] + [Rule] snippet (Loon does NOT support DOMAIN-SET inside [Rule])."""
    direct_lines = [f"DOMAIN-SUFFIX,{d},DIRECT" for d in cfg["direct_domains"]]
    reject_lines = [f"DOMAIN-SUFFIX,{d},REJECT" for d in cfg["reject_domains"]]
    proxy_lines = [f"DOMAIN-SUFFIX,{d},PROXY" for d in cfg["proxy_domains"]]
    inline_priv = [f"{kind},{cidr},DIRECT,no-resolve" for kind, cidr in INLINE_PRIVATE_CIDRS]

    parts = [
        "# Loon 专用 [Rule] + [Remote Rule] 规则段（0 DNS / 0 IPv6 泄露加固版）",
        "# 由 proxy-rules-hub/scripts/build.py 自动生成，请勿直接手改，需调整自定义域名请修改 custom.yaml",
        "# 说明：Loon 远程规则必须写在 [Remote Rule] 且不支持 DOMAIN-SET，请确保主策略组名为 PROXY。",
        "# 推荐在 Loon [General] 中同步配置纯 IP DoH 与防泄露参数：",
        "#   dns-server = 223.5.5.5, 119.29.29.29",
        "#   doh-server = https://223.5.5.5/dns-query, https://1.12.12.12/dns-query",
        "#   ipv6 = true",
        "#   disable-stun = true",
        "# 屏蔽 QUIC：Loon 不在 [General] 配置 block-quic，请在 [Proxy] / [Remote Proxy] 节点或订阅参数中添加 block-quic=true。",
        "# 注意：Loon 优先级为 [Rule] 本地规则 > [Remote Rule] 远程规则 > FINAL；",
        "#       GEOIP,CN 与 IP-CIDR6,::/0 均带 no-resolve，纯域名请求会跳过它们进入 [Remote Rule] 精确匹配。",
        "",
        "[Rule]",
        "# [1] 局域网与私有地址直连（全部显式内联 no-resolve）",
    ]
    parts.extend(inline_priv)

    if reject_lines or proxy_lines or direct_lines:
        parts.append("")
        parts.append("# [2] 用户自定义规则（来自 custom.yaml，优先级最高）")
        parts.extend(reject_lines)
        parts.extend(proxy_lines)
        parts.extend(direct_lines)

    parts.extend(
        [
            "",
            "# [5b] 国内 IP 直连（含国内 IPv6 裸连；no-resolve 防止触发本地 DNS 泄露）+ 拦截剩余海外裸 IPv6 + 最终兜底走代理",
            "GEOIP,CN,DIRECT,no-resolve",
            "IP-CIDR6,::/0,REJECT,no-resolve",
            "FINAL,PROXY",
            "",
            "[Remote Rule]",
            "# 按自上而下顺序匹配（全量活跃源，0 DOMAIN-REGEX、0 隐藏 IP 规则）：私有域名 -> 海外大厂国内 CDN -> 海外 AI / GFW / 海外域名 -> 国内域名",
            f"{APPLE_RULES_URLS['private']}, policy=DIRECT, tag=Private-Domains, enabled=true",
            f"{APPLE_RULES_URLS['steam_cn']}, policy=DIRECT, tag=Steam-CN, enabled=true",
            f"{APPLE_RULES_URLS['microsoft_cn']}, policy=DIRECT, tag=Microsoft-CN, enabled=true",
            f"{APPLE_RULES_URLS['apple_cn']}, policy=DIRECT, tag=Apple-CN, enabled=true",
            f"{APPLE_RULES_URLS['ai']}, policy=PROXY, tag=AI-Overseas, enabled=true",
            f"{APPLE_RULES_URLS['gfw']}, policy=PROXY, tag=GFW, enabled=true",
            f"{APPLE_RULES_URLS['proxy_ruleset']}, policy=PROXY, tag=Proxy-Domains, enabled=true",
            f"{APPLE_RULES_URLS['direct_ruleset']}, policy=DIRECT, tag=Direct-CN, enabled=true",
            "",
        ]
    )
    return "\n".join(parts)


def write_output(rel_path, content):
    full = os.path.join(DIST_DIR, rel_path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    print(f"[GENERATED] dist/{rel_path} ({len(content.encode('utf-8'))} bytes)")


def main():
    cfg = parse_custom_yaml(CUSTOM_YAML)
    write_output("clash-verge/Script.js", build_clash_verge_script(cfg))
    write_output("mihomo/override.yaml", build_mihomo_override_yaml(cfg))
    write_output("v2rayn/routing.json", build_v2rayn_routing(cfg))
    write_output("v2rayn/dns-xray.json", build_v2rayn_dns_xray(cfg))
    write_output("v2rayn/dns-singbox.json", build_v2rayn_dns_singbox(cfg))
    write_output("sing-box/route.json", build_singbox_full_dns_route(cfg))
    write_output("shadowrocket/rules.conf", build_shadowrocket_conf(cfg))
    write_output("surge/rules-snippet.conf", build_surge_snippet(cfg))
    write_output("loon/rules-snippet.conf", build_loon_snippet(cfg))
    print("All 9 client outputs (7 ecosystems) built successfully.")


if __name__ == "__main__":
    main()
