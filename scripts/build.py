#!/usr/bin/env python3
"""
Zero-dependency builder for proxy-rules-hub.
Reads custom.yaml and generates synchronized, zero-DNS-leak configs for all major proxy clients:
  1. Clash Verge Rev / Mihomo Party / FlClash -> dist/clash-verge/Script.js
  2. OpenClash / CMFA / Stash / Mihomo YAML   -> dist/mihomo/override.yaml
  3. v2rayN / v2rayNG (Xray & sing-box)       -> dist/v2rayn/routing.json
                                              -> dist/v2rayn/dns-xray.json
                                              -> dist/v2rayn/dns-singbox.json
  4. sing-box 1.12+ (SFI / SFA / Core)        -> dist/sing-box/route.json (full dns + route)
  5. Shadowrocket (iOS)                       -> dist/shadowrocket/rules.conf
  6. Surge / Loon ([Rule] drop-in snippet)    -> dist/surge-loon/rules-snippet.conf
"""

import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CUSTOM_YAML = os.path.join(ROOT, "custom.yaml")
DIST_DIR = os.path.join(ROOT, "dist")

# Permanent IETF RFC private/local CIDRs (inline with explicit no-resolve so clients never trigger local DNS)
INLINE_PRIVATE_CIDRS = [
    ("IP-CIDR", "10.0.0.0/8"),
    ("IP-CIDR", "100.64.0.0/10"),
    ("IP-CIDR", "127.0.0.0/8"),
    ("IP-CIDR", "169.254.0.0/16"),
    ("IP-CIDR", "172.16.0.0/12"),
    ("IP-CIDR", "192.168.0.0/16"),
    ("IP-CIDR", "224.0.0.0/4"),
    ("IP-CIDR", "255.255.255.255/32"),
    ("IP-CIDR6", "fc00::/7"),
    ("IP-CIDR6", "fe80::/10"),
]


def parse_custom_yaml(path):
    """Minimal, strict stdlib parser for custom.yaml list sections."""
    cfg = {
        "direct_domains": [],
        "proxy_domains": [],
        "reject_domains": [],
    }
    current_key = None
    with open(path, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            m_key = re.match(r"^([a-zA-Z0-9_]+)\s*:\s*(\[\s*\])?$", line)
            if m_key:
                key = m_key.group(1)
                if key not in cfg:
                    raise ValueError(f"Unknown key in custom.yaml: {key}")
                current_key = key
                continue
            if line.startswith("-") and current_key is not None:
                val = line[1:].strip().strip('"').strip("'").lower()
                if val and val not in cfg[current_key]:
                    cfg[current_key].append(val)
                continue
            raise ValueError(f"Invalid line in custom.yaml: {raw_line.rstrip()}")
    return cfg


def get_fake_ip_filter(cfg):
    extra_fake_ip = [f"+.{d}" for d in cfg["direct_domains"]]
    base_fake_ip = [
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
    ]
    out = []
    for item in base_fake_ip + extra_fake_ip:
        if item not in out:
            out.append(item)
    return out


def get_mihomo_quic_overseas_rule(cfg):
    or_clauses = [
        "(GEOSITE,category-ai-!cn)",
        "(GEOSITE,gfw)",
        "(GEOSITE,geolocation-!cn)",
    ] + [f"(DOMAIN-SUFFIX,{d})" for d in cfg["proxy_domains"]]
    return f"AND,((NETWORK,UDP),(DST-PORT,443),(OR,({','.join(or_clauses)}))),REJECT"


def build_clash_verge_script(cfg):
    direct_domains = cfg["direct_domains"]
    proxy_domains = cfg["proxy_domains"]
    reject_domains = cfg["reject_domains"]

    direct_policy_key = ",".join(f"+.{d}" for d in direct_domains)
    proxy_policy_key = ",".join(f"+.{d}" for d in proxy_domains)
    fake_ip_filter = get_fake_ip_filter(cfg)
    quic_overseas_rule = get_mihomo_quic_overseas_rule(cfg)

    rules_js_lines = [
        '    // [1] 局域网与私有地址直连',
        '    "GEOSITE,private,DIRECT",',
        '    "GEOIP,private,DIRECT,no-resolve",',
        '',
        '    // [2] 微软 / 苹果 / Steam 等海外大厂的国内专属 CDN 与更新下载直连（0 冲突，防偷跑流量）',
        '    "GEOSITE,category-games@cn,DIRECT",',
        '    "GEOSITE,microsoft@cn,DIRECT",',
        '    "GEOSITE,apple@cn,DIRECT",',
    ]
    if direct_domains:
        rules_js_lines.append('')
        rules_js_lines.append('    // [3] 自定义直连补充（来自 custom.yaml）')
        for d in direct_domains:
            rules_js_lines.append(f'    "DOMAIN-SUFFIX,{d},DIRECT",')
    if reject_domains:
        rules_js_lines.append('')
        rules_js_lines.append('    // [3b] 自定义屏蔽（来自 custom.yaml）')
        for d in reject_domains:
            rules_js_lines.append(f'    "DOMAIN-SUFFIX,{d},REJECT",')
    rules_js_lines.extend([
        '',
        '    // [4] 海外 AI / GFW / 非中国域名 / 自定义代理优先（位于 cn 之前，根治重叠与 .ms 泄漏）',
        '    //     先精准拦截上述海外流量的 QUIC (UDP 443)，强制回退 TCP/HTTP2，不误伤国内 QUIC',
        f'    {json.dumps(quic_overseas_rule, ensure_ascii=False)},',
        '    "GEOSITE,category-ai-!cn," + aiRuleTarget,',
        '    "GEOSITE,gfw,PROXY",',
        '    "GEOSITE,geolocation-!cn,PROXY",',
    ])
    for d in proxy_domains:
        rules_js_lines.append(f'    "DOMAIN-SUFFIX,{d},PROXY",')
    rules_js_lines.extend([
        '',
        '    // [5] 国内域名 & 国内 IP 直连（含未收录的国内小众站点与国内 QUIC；未收录域名由 #PROXY DNS 解析，0 泄露）',
        '    "GEOSITE,cn,DIRECT",',
        '    "GEOIP,CN,DIRECT",',
        '',
        '    // [6] 其余未收录海外流量的 QUIC 拦截 + 最终兜底代理（明天新出的 AI 也零漏网）',
        '    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",',
        '    "MATCH,PROXY",',
    ])

    fake_ip_js = ",\n".join(f"      {json.dumps(x, ensure_ascii=False)}" for x in fake_ip_filter)
    direct_policy_line = (
        f'  nameserverPolicy[{json.dumps(direct_policy_key, ensure_ascii=False)}] = CN_DOH.slice();\n'
        if direct_policy_key
        else ""
    )
    proxy_policy_line = (
        f'  nameserverPolicy[{json.dumps(proxy_policy_key, ensure_ascii=False)}] = OVERSEAS_DOH.slice();\n'
        if proxy_policy_key
        else ""
    )

    return f"""// Clash Verge Rev 全局扩展脚本（一劳永逸 · 极简零漏 · 自动进化 · 全节点自适应）
// 由 proxy-rules-hub/scripts/build.py 自动生成，请勿直接手改，需调整自定义域名请修改 custom.yaml
// 兼容：单节点自建 VPS / 多节点自建 VPS（如 hy2+reality）/ 大型多地区机场订阅（自动过滤信息节点 + 自动隔离 AI 避开港俄）

const INFO_NODE_REGEX =
  /剩余|流量|到期|过期|套餐|官网|网址|重置|更新|订阅|公告|通知|维护|群组|频道|客服|邀请|返利|失联|expire|traffic|reset/i;

// OpenAI / Claude / Gemini / Meta Muse 等主流 AI 封锁地区（港澳俄中，兼容中英文大小写节点名且零误伤）
const AI_BLOCKED_REGION_STRICT =
  /香港|澳门|俄罗斯|中国|回国|🇭🇰|🇲🇴|🇷🇺|🇨🇳|(?:^|[^A-Za-z])(?:HK|HKT|HKBN|MO|RU|CN)(?:[^A-Za-z]|$)/;
const AI_BLOCKED_REGION_EN = /hong\\s*kong|macau|macao|russia/i;

function isAiBlockedRegion(name) {{
  return AI_BLOCKED_REGION_STRICT.test(name) || AI_BLOCKED_REGION_EN.test(name);
}}

const CN_DOH = [
  "https://223.5.5.5/dns-query#DIRECT",
  "https://1.12.12.12/dns-query#DIRECT",
];

const OVERSEAS_DOH = [
  "https://1.1.1.1/dns-query#PROXY",
  "https://8.8.8.8/dns-query#PROXY",
];

const TEST_URL = "https://www.gstatic.com/generate_204";

function ensureDirectTag(server) {{
  if (typeof server !== "string") return server;
  if (server.indexOf("#") !== -1) return server;
  // 纯 IP 或 DoH/DoT 加上 #DIRECT，避免开启 respect-rules 后解析节点域名死循环
  return server + "#DIRECT";
}}

function uniqueList(arr) {{
  const seen = {{}};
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

function main(config, profileName) {{
  if (!config || typeof config !== "object") return config;

  // 1. 提取真实有效节点（兼容 proxies 与 proxy-providers）
  const allProxies = Array.isArray(config.proxies) ? config.proxies : [];
  const providerNames =
    config["proxy-providers"] && typeof config["proxy-providers"] === "object"
      ? Object.keys(config["proxy-providers"])
      : [];

  let realProxyNames = allProxies
    .filter(function (p) {{
      return p && p.name && !INFO_NODE_REGEX.test(p.name);
    }})
    .map(function (p) {{
      return p.name;
    }});

  // 安全兜底：如果极端情况下所有节点都被过滤掉，则保留全部节点
  if (realProxyNames.length === 0 && allProxies.length > 0) {{
    realProxyNames = allProxies
      .filter(function (p) {{
        return p && p.name;
      }})
      .map(function (p) {{
        return p.name;
      }});
  }}

  // 若既无 proxies 又无 proxy-providers，原样返回防止报错
  if (realProxyNames.length === 0 && providerNames.length === 0) {{
    return config;
  }}

  // 2. 自适应构建极简策略组（1 节点 / 2+ 自建节点 / 多地区含港俄机场）
  const proxyGroups = [];
  const hasMultipleNodes = realProxyNames.length > 1 || providerNames.length > 0;

  // 检测是否同时包含「AI 封锁地区节点」与「AI 可用地区节点」
  const hasBlockedAiNode = realProxyNames.some(function (n) {{
    return isAiBlockedRegion(n);
  }});
  const aiSafeNames = realProxyNames.filter(function (n) {{
    return !isAiBlockedRegion(n);
  }});
  const needDedicatedAiGroup = hasBlockedAiNode && aiSafeNames.length > 0;
  const aiRuleTarget = needDedicatedAiGroup ? "AI 专用" : "PROXY";

  // 主入口策略组：固定命名为 PROXY（与 DNS #PROXY 完全对齐，换任何节点永不失效）
  const mainGroupProxies = [];
  if (hasMultipleNodes) {{
    mainGroupProxies.push("故障转移");
    mainGroupProxies.push("最低延迟");
  }}
  for (let i = 0; i < realProxyNames.length; i++) {{
    mainGroupProxies.push(realProxyNames[i]);
  }}
  if (!hasMultipleNodes) {{
    mainGroupProxies.push("DIRECT");
  }}

  const mainGroup = {{
    name: "PROXY",
    type: "select",
    proxies: mainGroupProxies,
  }};
  if (providerNames.length > 0) {{
    mainGroup.use = providerNames;
  }}
  proxyGroups.push(mainGroup);

  // 多地区含港俄节点的机场：自动生成精简「AI 专用」组（排除港澳俄节点，默认固定非港俄节点防频繁跳 IP 风控）
  if (needDedicatedAiGroup) {{
    proxyGroups.push({{
      name: "AI 专用",
      type: "select",
      proxies: aiSafeNames.concat(["PROXY"]),
    }});
  }}

  // 多节点配置：自动生成故障转移（优先首选节点如 hy2，断流时秒切备用如 reality）+ 最低延迟测速
  if (hasMultipleNodes) {{
    const fallbackGroup = {{
      name: "故障转移",
      type: "fallback",
      url: TEST_URL,
      interval: 120,
      lazy: true,
    }};
    const urlTestGroup = {{
      name: "最低延迟",
      type: "url-test",
      url: TEST_URL,
      interval: 300,
      tolerance: 50,
      lazy: true,
    }};
    if (realProxyNames.length > 0) {{
      fallbackGroup.proxies = realProxyNames.slice();
      urlTestGroup.proxies = realProxyNames.slice();
    }}
    if (providerNames.length > 0) {{
      fallbackGroup.use = providerNames;
      urlTestGroup.use = providerNames;
    }}
    proxyGroups.push(fallbackGroup);
    proxyGroups.push(urlTestGroup);
  }}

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
  config["geox-url"] = {{
    geoip: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat",
    geosite: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat",
    mmdb: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb",
    asn: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb",
  }};
  config["profile"] = {{
    "store-selected": true,
    "store-fake-ip": true,
  }};

  // 4. 域名嗅探（兜底直连 IP / 应用内置 DoH 场景，防止按 IP 误判）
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
    "skip-domain": ["Mijia Cloud", "dlg.io.mi.com", "+.push.apple.com"],
  }};

  // 5. TUN 优化参数（保留 Clash Verge 界面上的 TUN 开关状态，不强行覆盖开关）
  const origTun = config.tun && typeof config.tun === "object" ? config.tun : {{}};
  config["tun"] = {{
    enable: typeof origTun.enable === "boolean" ? origTun.enable : true,
    stack: "mixed",
    device: "Mihomo",
    "auto-route": true,
    "auto-detect-interface": true,
    "strict-route": true,
    "endpoint-independent-nat": true,
    "dns-hijack": ["any:53", "tcp://any:53"],
    mtu: 1500,
  }};

  // 6. 零泄漏 DNS 体系（自动兼容原订阅的自定义节点解析 DNS，如魔戒的 edgequery）
  const origDns = config.dns && typeof config.dns === "object" ? config.dns : {{}};
  const origProxyDns = Array.isArray(origDns["proxy-server-nameserver"])
    ? origDns["proxy-server-nameserver"].map(ensureDirectTag)
    : [];
  const mergedProxyServerDns = uniqueList(origProxyDns.concat(CN_DOH));

  // 构建严格有序的 nameserver-policy（与 rules 优先级 100% 镜像对齐）
  const nameserverPolicy = {{}};

  // 6a. 仅保留原订阅针对「自身代理节点域名」的定制解析（如魔戒的 edgequery），防止机场脏规则污染正常域名
  const proxyServerHosts = {{}};
  for (let i = 0; i < allProxies.length; i++) {{
    if (allProxies[i] && typeof allProxies[i].server === "string") {{
      proxyServerHosts[allProxies[i].server.toLowerCase()] = true;
    }}
  }}
  const serverHostList = Object.keys(proxyServerHosts);

  if (origDns["nameserver-policy"] && typeof origDns["nameserver-policy"] === "object") {{
    const origPolicy = origDns["nameserver-policy"];
    const origKeys = Object.keys(origPolicy);
    for (let i = 0; i < origKeys.length; i++) {{
      const k = origKeys[i];
      if (/^(geosite|rule-set):/i.test(k.trim())) continue;
      const kLower = k.toLowerCase();
      const isForProxyServer = serverHostList.some(function (h) {{
        return kLower.indexOf(h) !== -1;
      }});
      if (!isForProxyServer) continue;
      const val = origPolicy[k];
      if (Array.isArray(val)) {{
        nameserverPolicy[k] = val.map(ensureDirectTag);
      }} else if (typeof val === "string") {{
        nameserverPolicy[k] = ensureDirectTag(val);
      }}
    }}
  }}

  // 6b. 私有地址 + 海外大厂国内 CDN + 自定义直连补充 -> 国内加密 DoH (#DIRECT)
  nameserverPolicy["geosite:private,category-games@cn,microsoft@cn,apple@cn"] = CN_DOH.slice();
{direct_policy_line}
  // 6c. 海外 AI / GFW / 非中国域名 / 自定义代理 -> 严格走代理加密 DoH (#PROXY)，先于 geosite:cn
  nameserverPolicy["geosite:category-ai-!cn,gfw,geolocation-!cn"] = OVERSEAS_DOH.slice();
{proxy_policy_line}
  // 6d. 其余国内域名 -> 国内加密 DoH (#DIRECT)
  nameserverPolicy["geosite:cn"] = CN_DOH.slice();

  config["dns"] = {{
    enable: true,
    ipv6: false,
    "use-hosts": false,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "fake-ip-filter-mode": "blacklist",
    "fake-ip-filter": [
{fake_ip_js},
    ],
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "respect-rules": true,
    "proxy-server-nameserver": mergedProxyServerDns,
    "direct-nameserver": CN_DOH.slice(),
    nameserver: OVERSEAS_DOH.slice(),
    "nameserver-policy": nameserverPolicy,
  }};

  // 清理机场自带的冗余 rule-providers 与陈旧静态 hosts
  delete config["rule-providers"];
  delete config["hosts"];

  // 7. 极简全自动进化分流规则
  config["rules"] = [
{chr(10).join(rules_js_lines)}
  ];

  return config;
}}
"""


def build_mihomo_override_yaml(cfg):
    """Standalone YAML override for OpenClash / Clash Meta for Android / Stash / Mihomo."""
    direct_domains = cfg["direct_domains"]
    proxy_domains = cfg["proxy_domains"]
    reject_domains = cfg["reject_domains"]
    fake_ip_filter = get_fake_ip_filter(cfg)
    quic_overseas_rule = get_mihomo_quic_overseas_rule(cfg)

    direct_policy_key = ",".join(f"+.{d}" for d in direct_domains)
    proxy_policy_key = ",".join(f"+.{d}" for d in proxy_domains)

    lines = [
        "# Mihomo / OpenClash / Clash Meta for Android (CMFA) / Stash 纯 YAML 规则覆写模板",
        "# 由 proxy-rules-hub/scripts/build.py 自动生成，请勿直接手改，需调整自定义域名请修改 custom.yaml",
        "# 前置要求：你的主代理策略组名称需为 PROXY（如原订阅为其他名称，请将下方 PROXY 替换为对应组名）",
        "",
        "mode: rule",
        "ipv6: false",
        "unified-delay: true",
        "tcp-concurrent: true",
        "find-process-mode: always",
        "keep-alive-idle: 60",
        "keep-alive-interval: 15",
        "geodata-mode: true",
        "geo-auto-update: true",
        "geo-update-interval: 24",
        "geox-url:",
        '  geoip: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat"',
        '  geosite: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat"',
        '  mmdb: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb"',
        '  asn: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb"',
        "profile:",
        "  store-selected: true",
        "  store-fake-ip: true",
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
        '    - "Mijia Cloud"',
        '    - "dlg.io.mi.com"',
        '    - "+.push.apple.com"',
        "",
        "dns:",
        "  enable: true",
        "  ipv6: false",
        "  use-hosts: false",
        "  enhanced-mode: fake-ip",
        "  fake-ip-range: 198.18.0.1/16",
        "  fake-ip-filter-mode: blacklist",
        "  fake-ip-filter:",
    ]
    for item in fake_ip_filter:
        lines.append(f"    - {json.dumps(item, ensure_ascii=False)}")
    lines.extend([
        "  default-nameserver:",
        "    - 223.5.5.5",
        "    - 119.29.29.29",
        "  respect-rules: true",
        "  proxy-server-nameserver:",
        '    - "https://223.5.5.5/dns-query#DIRECT"',
        '    - "https://1.12.12.12/dns-query#DIRECT"',
        "  direct-nameserver:",
        '    - "https://223.5.5.5/dns-query#DIRECT"',
        '    - "https://1.12.12.12/dns-query#DIRECT"',
        "  nameserver:",
        '    - "https://1.1.1.1/dns-query#PROXY"',
        '    - "https://8.8.8.8/dns-query#PROXY"',
        "  nameserver-policy:",
        '    "geosite:private,category-games@cn,microsoft@cn,apple@cn":',
        '      - "https://223.5.5.5/dns-query#DIRECT"',
        '      - "https://1.12.12.12/dns-query#DIRECT"',
    ])
    if direct_policy_key:
        lines.extend([
            f"    {json.dumps(direct_policy_key, ensure_ascii=False)}:",
            '      - "https://223.5.5.5/dns-query#DIRECT"',
            '      - "https://1.12.12.12/dns-query#DIRECT"',
        ])
    lines.extend([
        '    "geosite:category-ai-!cn,gfw,geolocation-!cn":',
        '      - "https://1.1.1.1/dns-query#PROXY"',
        '      - "https://8.8.8.8/dns-query#PROXY"',
    ])
    if proxy_policy_key:
        lines.extend([
            f"    {json.dumps(proxy_policy_key, ensure_ascii=False)}:",
            '      - "https://1.1.1.1/dns-query#PROXY"',
            '      - "https://8.8.8.8/dns-query#PROXY"',
        ])
    lines.extend([
        '    "geosite:cn":',
        '      - "https://223.5.5.5/dns-query#DIRECT"',
        '      - "https://1.12.12.12/dns-query#DIRECT"',
        "",
        "rules:",
        "  # [1] 局域网与私有地址直连",
        "  - GEOSITE,private,DIRECT",
        "  - GEOIP,private,DIRECT,no-resolve",
        "  # [2] 微软 / 苹果 / Steam 国内 CDN 直连",
        "  - GEOSITE,category-games@cn,DIRECT",
        "  - GEOSITE,microsoft@cn,DIRECT",
        "  - GEOSITE,apple@cn,DIRECT",
    ])
    if direct_domains:
        lines.append("  # [3] 自定义直连补充（来自 custom.yaml）")
        for d in direct_domains:
            lines.append(f"  - DOMAIN-SUFFIX,{d},DIRECT")
    if reject_domains:
        lines.append("  # [3b] 自定义屏蔽（来自 custom.yaml）")
        for d in reject_domains:
            lines.append(f"  - DOMAIN-SUFFIX,{d},REJECT")
    lines.extend([
        "  # [4] 海外 AI / GFW / 非中国域名 / 自定义代理优先（先精准拦截海外 QUIC）",
        f"  - {json.dumps(quic_overseas_rule, ensure_ascii=False)}",
        "  - GEOSITE,category-ai-!cn,PROXY",
        "  - GEOSITE,gfw,PROXY",
        "  - GEOSITE,geolocation-!cn,PROXY",
    ])
    for d in proxy_domains:
        lines.append(f"  - DOMAIN-SUFFIX,{d},PROXY")
    lines.extend([
        "  # [5] 国内域名 & 国内 IP 直连（未收录域名由 #PROXY DNS 解析，0 泄露）",
        "  - GEOSITE,cn,DIRECT",
        "  - GEOIP,CN,DIRECT",
        "  # [6] 其余未知海外流量 QUIC 拦截 + 最终兜底代理",
        '  - "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"',
        "  - MATCH,PROXY",
        "",
    ])
    return "\n".join(lines)


def build_v2rayn_routing(cfg):
    direct_extra = [f"domain:{d}" for d in cfg["direct_domains"]]
    proxy_extra = [f"domain:{d}" for d in cfg["proxy_domains"]]
    reject_extra = [f"domain:{d}" for d in cfg["reject_domains"]]

    overseas_domains = [
        "geosite:category-ai-!cn",
        "geosite:gfw",
        "geosite:geolocation-!cn",
    ] + proxy_extra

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
        {
            "type": "field",
            "outboundTag": "direct",
            "domain": [
                "geosite:category-games@cn",
                "geosite:microsoft@cn",
                "geosite:apple@cn",
            ] + direct_extra,
            "enabled": True,
            "remarks": "3. 微软/苹果/Steam 国内 CDN 与自定义直连",
        },
    ]

    if reject_extra:
        rules.append(
            {
                "type": "field",
                "outboundTag": "block",
                "domain": reject_extra,
                "enabled": True,
                "remarks": "3b. 自定义屏蔽域名",
            }
        )

    rules.extend(
        [
            {
                "type": "field",
                "outboundTag": "block",
                "network": "udp",
                "port": "443",
                "domain": overseas_domains,
                "enabled": True,
                "remarks": "4. 拦截海外 QUIC (UDP 443) 回退 TCP（保留国内 QUIC）",
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "domain": overseas_domains,
                "enabled": True,
                "remarks": "5. 海外 AI / GFW / 非中国域名 / .ms 优先走代理（位于 cn 之前）",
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
                "remarks": "7. 国内 IP 直连（配合 dns-xray.json 或 domainStrategy=AsIs 均 0 泄露）",
            },
            {
                "type": "field",
                "outboundTag": "block",
                "network": "udp",
                "port": "443",
                "enabled": True,
                "remarks": "8. 拦截剩余未知海外流量 QUIC (UDP 443)",
            },
            {
                "type": "field",
                "outboundTag": "proxy",
                "port": "0-65535",
                "enabled": True,
                "remarks": "9. 最终兜底全部走代理（零漏网）",
            },
        ]
    )

    return json.dumps(rules, ensure_ascii=False, indent=2) + "\n"


def build_v2rayn_dns_xray(cfg):
    """Zero-DNS-leak Xray DNS config for v2rayN (Settings -> DNS Settings -> Xray)."""
    direct_extra = [f"domain:{d}" for d in cfg["direct_domains"]]
    proxy_extra = [f"domain:{d}" for d in cfg["proxy_domains"]]

    doc = {
        "queryStrategy": "UseIPv4",
        "servers": [
            {
                "address": "https+local://223.5.5.5/dns-query",
                "domains": [
                    "geosite:private",
                    "geosite:category-games@cn",
                    "geosite:microsoft@cn",
                    "geosite:apple@cn",
                ] + direct_extra,
                "skipFallback": True,
            },
            {
                "address": "https://1.1.1.1/dns-query",
                "domains": [
                    "geosite:category-ai-!cn",
                    "geosite:gfw",
                    "geosite:geolocation-!cn",
                ] + proxy_extra,
            },
            {
                "address": "https+local://223.5.5.5/dns-query",
                "domains": ["geosite:cn"],
                "expectIPs": ["geoip:cn"],
            },
            "https://1.1.1.1/dns-query",
            "https://8.8.8.8/dns-query",
        ],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def build_singbox_dns_obj(cfg):
    """Shared zero-DNS-leak sing-box 1.12+ DNS block (pure IP DoH, ipv4_only, remote final).
    Uses exact v2rayN-compatible tag names (geosite-*@cn) so both standalone sing-box and v2rayN match 1:1.
    """
    direct_domains = cfg["direct_domains"]
    proxy_domains = cfg["proxy_domains"]

    dns_rules = [
        {
            "rule_set": [
                "geosite-private",
                "geosite-category-games@cn",
                "geosite-microsoft@cn",
                "geosite-apple@cn",
            ],
            "server": "dns-direct",
        },
    ]
    if direct_domains:
        dns_rules.append({"domain_suffix": direct_domains, "server": "dns-direct"})

    dns_rules.append(
        {
            "rule_set": [
                "geosite-category-ai-!cn",
                "geosite-gfw",
                "geosite-geolocation-!cn",
            ],
            "server": "dns-remote",
        }
    )
    if proxy_domains:
        dns_rules.append({"domain_suffix": proxy_domains, "server": "dns-remote"})

    dns_rules.append({"rule_set": "geosite-cn", "server": "dns-direct"})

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
                "detour": "direct",
            },
        ],
        "rules": dns_rules,
        "final": "dns-remote",
        "strategy": "ipv4_only",
        "independent_cache": True,
    }


def build_v2rayn_dns_singbox(cfg):
    """Zero-DNS-leak sing-box 1.12+ DNS snippet for v2rayN (Settings -> DNS Settings -> sing-box)."""
    return json.dumps(build_singbox_dns_obj(cfg), ensure_ascii=False, indent=2) + "\n"


def build_singbox_full_dns_route(cfg):
    """Complete zero-DNS-leak sing-box 1.12+ dns + route config with binary .srs rule_sets."""
    direct_domains = cfg["direct_domains"]
    proxy_domains = cfg["proxy_domains"]
    reject_domains = cfg["reject_domains"]

    rules = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"ip_is_private": True, "outbound": "direct"},
        {
            "rule_set": [
                "geosite-private",
                "geosite-category-games@cn",
                "geosite-microsoft@cn",
                "geosite-apple@cn",
            ],
            "outbound": "direct",
        },
    ]

    if direct_domains:
        rules.append({"domain_suffix": direct_domains, "outbound": "direct"})

    if reject_domains:
        rules.append({"domain_suffix": reject_domains, "action": "reject"})

    # Surgical overseas QUIC (UDP 443) reject -> forces TCP/HTTP2 without touching domestic QUIC
    rules.append(
        {
            "network": "udp",
            "port": 443,
            "rule_set": [
                "geosite-category-ai-!cn",
                "geosite-gfw",
                "geosite-geolocation-!cn",
            ],
            "action": "reject",
        }
    )
    if proxy_domains:
        rules.append(
            {
                "network": "udp",
                "port": 443,
                "domain_suffix": proxy_domains,
                "action": "reject",
            }
        )

    rules.append(
        {
            "rule_set": [
                "geosite-category-ai-!cn",
                "geosite-gfw",
                "geosite-geolocation-!cn",
            ],
            "outbound": "proxy",
        }
    )
    if proxy_domains:
        rules.append({"domain_suffix": proxy_domains, "outbound": "proxy"})

    # Separate geosite-cn and geoip-cn; geoip-cn resolves unlisted domains via dns-remote (0 DNS leak)
    rules.extend(
        [
            {"rule_set": "geosite-cn", "outbound": "direct"},
            {"rule_set": "geoip-cn", "outbound": "direct"},
            {"network": "udp", "port": 443, "action": "reject"},
        ]
    )

    srs_base = "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing"
    rule_sets = [
        ("geosite-private", f"{srs_base}/geo/geosite/private.srs"),
        ("geosite-category-games@cn", f"{srs_base}/geo/geosite/category-games@cn.srs"),
        ("geosite-microsoft@cn", f"{srs_base}/geo/geosite/microsoft@cn.srs"),
        ("geosite-apple@cn", f"{srs_base}/geo/geosite/apple@cn.srs"),
        ("geosite-category-ai-!cn", f"{srs_base}/geo/geosite/category-ai-!cn.srs"),
        ("geosite-gfw", f"{srs_base}/geo/geosite/gfw.srs"),
        ("geosite-geolocation-!cn", f"{srs_base}/geo/geosite/geolocation-!cn.srs"),
        ("geosite-cn", f"{srs_base}/geo/geosite/cn.srs"),
        ("geoip-cn", f"{srs_base}/geo/geoip/cn.srs"),
    ]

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
                    "download_detour": "direct",
                    "update_interval": "1d",
                }
                for tag, url in rule_sets
            ],
        },
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def _build_surge_rule_lines(cfg, final_line):
    direct_lines = [f"DOMAIN-SUFFIX,{d},DIRECT" for d in cfg["direct_domains"]]
    reject_lines = [f"DOMAIN-SUFFIX,{d},REJECT" for d in cfg["reject_domains"]]
    proxy_lines = [f"DOMAIN-SUFFIX,{d},PROXY" for d in cfg["proxy_domains"]]
    inline_priv = [f"{kind},{cidr},DIRECT,no-resolve" for kind, cidr in INLINE_PRIVATE_CIDRS]

    lines = [
        "[Rule]",
        "# [1] 局域网与私有地址直连（全部显式内联 no-resolve，绝不触发本地 DNS 解析）",
        "RULE-SET,https://testingcf.jsdelivr.net/gh/Loyalsoldier/surge-rules@release/ruleset/private.txt,DIRECT",
    ]
    lines.extend(inline_priv)
    lines.extend(
        [
            "",
            "# [2] 微软 / 苹果 / Steam 等海外大厂的国内专属 CDN 直连（纯域名列表，0 IP 规则，0 冲突）",
            "RULE-SET,https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/classical/category-games@cn.list,DIRECT",
            "RULE-SET,https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/classical/microsoft@cn.list,DIRECT",
            "RULE-SET,https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/classical/apple@cn.list,DIRECT",
        ]
    )
    if direct_lines:
        lines.append("")
        lines.append("# [3] 自定义直连补充（来自 custom.yaml）")
        lines.extend(direct_lines)
    if reject_lines:
        lines.append("")
        lines.append("# [3b] 自定义屏蔽（来自 custom.yaml）")
        lines.extend(reject_lines)
    lines.extend(
        [
            "",
            "# [4] 海外 AI / GFW / 非中国域名 / 自定义代理优先（位于国内规则之前，根治重叠与 .ms 泄漏）",
            "RULE-SET,https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/classical/category-ai-!cn.list,PROXY",
            "RULE-SET,https://testingcf.jsdelivr.net/gh/Loyalsoldier/surge-rules@release/ruleset/gfw.txt,PROXY",
            "DOMAIN-SET,https://testingcf.jsdelivr.net/gh/Loyalsoldier/surge-rules@release/proxy.txt,PROXY",
        ]
    )
    lines.extend(proxy_lines)
    lines.extend(
        [
            "",
            "# [5] 国内域名（iOS 低内存 DOMAIN-SET）& 国内 IP 直连（no-resolve 彻底防止未知海外域名触发本地 DNS 泄露）",
            "DOMAIN-SET,https://testingcf.jsdelivr.net/gh/Loyalsoldier/surge-rules@release/direct.txt,DIRECT",
            "GEOIP,CN,DIRECT,no-resolve",
            "",
            "# [6] 最终兜底全部走代理（由远端节点解析 DNS，彻底杜绝本地 DNS 泄露）",
            final_line,
        ]
    )
    return lines


def build_shadowrocket_conf(cfg):
    # 严格限定仅对纯局域网/Captive门户/时间同步/QQ本地登录/自定义直连域名返回真实 IP，绝不包含通配海外域名防止 DNS 泄露
    real_ip_list = [
        "*.lan",
        "*.local",
        "*.arpa",
        "captive.apple.com",
        "time.apple.com",
        "time-ios.apple.com",
        "time.asia.apple.com",
        "time.windows.com",
        "time1.cloud.tencent.com",
        "ntp.aliyun.com",
        "localhost.ptlogin2.qq.com",
        "localhost.sec.qq.com",
        "localhost.work.weixin.qq.com",
    ] + [f"*.{d}" for d in cfg["direct_domains"]]

    parts = [
        "# Shadowrocket 一劳永逸极简自动进化配置（0 DNS 泄露加固版）",
        "# 由 proxy-rules-hub/scripts/build.py 自动生成，请勿直接手改，需调整自定义域名请修改 custom.yaml",
        "# 说明：全部 DoH 均为纯 IP（0 引导解析泄露）、全部 IP 规则显式内联 no-resolve、所有远程列表均为纯域名无隐藏 IP 规则。",
        "",
        "[General]",
        "bypass-system = true",
        "skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, 169.254.0.0/16, 127.0.0.1, localhost, *.local, *.lan",
        "bypass-tun = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32",
        "dns-server = https://223.5.5.5/dns-query, https://1.12.12.12/dns-query",
        "fallback-dns-server = https://1.1.1.1/dns-query, https://8.8.8.8/dns-query",
        "ipv6 = false",
        "prefer-ipv6 = false",
        "dns-direct-system = false",
        "dns-fallback-system = false",
        "dns-direct-fallback-proxy = true",
        "icmp-auto-reply = true",
        "always-reject-url-rewrite = false",
        "private-ip-answer = true",
        "block-quic = all-proxy",
        "use-local-host-item-for-proxy = false",
        f"always-real-ip = {', '.join(real_ip_list)}",
        "",
    ]
    parts.extend(_build_surge_rule_lines(cfg, "FINAL,PROXY"))
    parts.extend(["", "[Host]", "localhost = 127.0.0.1", ""])
    return "\n".join(parts)


def build_surge_loon_snippet(cfg):
    parts = [
        "# Surge / Loon 通用 [Rule] 规则段（0 DNS 泄露加固版，直接替换或粘贴进你的 [Rule] 区）",
        "# 由 proxy-rules-hub/scripts/build.py 自动生成，请勿直接手改，需调整自定义域名请修改 custom.yaml",
        "# 说明：请确保主策略组名为 PROXY；所有 IP 规则均已显式带 no-resolve，避免触发本地 DNS 泄露。",
        "# 建议在 [General] 中关闭 IPv6 并使用纯 IP 加密 DoH：dns-server = https://223.5.5.5/dns-query, https://1.12.12.12/dns-query",
        "",
    ]
    parts.extend(_build_surge_rule_lines(cfg, "FINAL,PROXY"))
    parts.append("")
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
    write_output("surge-loon/rules-snippet.conf", build_surge_loon_snippet(cfg))
    print("All 8 client outputs (6 ecosystems) built successfully.")


if __name__ == "__main__":
    main()
