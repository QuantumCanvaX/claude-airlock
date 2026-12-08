// Clash Verge Rev / Mihomo 进阶全局扩展脚本（已脱敏通用模板）
// 作用：
//   1. 将订阅自带的多余策略组收敛为单一「节点选择」组（包含全部节点 + DIRECT），
//      规则模式与全局模式均可清晰切换节点；
//   2. 严格防 DNS 泄露（listen 127.0.0.1:53、ipv6: false、respect-rules: true，
//      海外 DoH 经代理节点解析，同时自动保留订阅自带的 proxy-server-nameserver-policy）；
//   3. 保留通用局域网/国内域名与 IP 直连及去广告规则（MetaCubeX 官方 mrs 规则集）。
// 注意：使用 Claude护盾 时仍建议将 Clash 切换至 Global（全局）模式并选定固定落地节点。

function main(config) {
  const hasProxies =
    (Array.isArray(config.proxies) && config.proxies.length > 0) ||
    (config["proxy-providers"] && Object.keys(config["proxy-providers"]).length > 0);
  if (!hasProxies) return config;

  // 关闭代理核心 IPv6，避免双栈泄露
  config.ipv6 = false;

  // ---------- 策略组：收敛为单一「节点选择」组 ----------
  const proxyNames = Array.isArray(config.proxies)
    ? config.proxies.map((p) => p && p.name).filter(Boolean)
    : [];
  const providerNames =
    config["proxy-providers"] && typeof config["proxy-providers"] === "object"
      ? Object.keys(config["proxy-providers"])
      : [];
  const mainGroup = {
    name: "节点选择",
    type: "select",
    proxies: [...proxyNames, "DIRECT"],
  };
  if (providerNames.length > 0) {
    mainGroup.use = providerNames;
  }
  config["proxy-groups"] = [mainGroup];

  // ---------- 规则集（MetaCubeX 官方 mrs，二进制格式，加载快） ----------
  const mrs = (file) =>
    `https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/${file}`;
  const provider = (behavior, url, path) => ({
    type: "http",
    behavior,
    format: "mrs",
    url,
    path: `./ruleset/${path}`,
    interval: 86400,
  });
  config["rule-providers"] = {
    ...(config["rule-providers"] || {}),
    private: provider("domain", mrs("geosite/private.mrs"), "private.mrs"),
    ads: provider("domain", mrs("geosite/category-ads-all.mrs"), "ads.mrs"),
    "cn-domain": provider("domain", mrs("geosite/cn.mrs"), "cn.mrs"),
    "cn-ip": provider("ipcidr", mrs("geoip/cn.mrs"), "cn-ip.mrs"),
  };

  // ---------- 连接性能优化（mihomo 推荐参数） ----------
  config["unified-delay"] = true;
  config["tcp-concurrent"] = true;
  config["keep-alive-idle"] = 15;
  config["keep-alive-interval"] = 30;
  config["disable-keep-alive"] = false;
  config.experimental = {
    ...(config.experimental || {}),
    "quic-go-disable-ecn": true,
  };

  // ---------- 保留订阅自带的节点域名解析策略（兼容私密 DoH 订阅） ----------
  const origDns = config.dns && typeof config.dns === "object" ? config.dns : {};
  const origNameserverPolicy =
    origDns["nameserver-policy"] && typeof origDns["nameserver-policy"] === "object"
      ? origDns["nameserver-policy"]
      : {};
  const origProxyServerPolicy =
    origDns["proxy-server-nameserver-policy"] &&
    typeof origDns["proxy-server-nameserver-policy"] === "object"
      ? origDns["proxy-server-nameserver-policy"]
      : {};
  const proxyServerPolicy = {
    ...origNameserverPolicy,
    ...origProxyServerPolicy,
  };

  // ---------- 可选：按需填入你的公司内网/办公直连域名（请勿提交真实内网域名到公开仓库） ----------
  const customDirectDomains = [
    // "corp.example.com",
  ];
  const customFakeIPFilter = customDirectDomains.map((d) => `+.${d}`);
  const customDnsPolicy = Object.fromEntries(
    customDirectDomains.map((d) => [`+.${d}`, ["system", "https://dns.alidns.com/dns-query"]])
  );

  // ---------- DNS（严格防 DNS 泄露：respect-rules=true，海外 DoH 经代理出口解析） ----------
  config.dns = {
    ...origDns,
    enable: true,
    listen: "127.0.0.1:53",
    ipv6: false,
    "prefer-h3": false,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "respect-rules": true,
    "fake-ip-filter": [
      "*.lan",
      "*.local",
      "*.arpa",
      "time.*.com",
      "ntp.*.com",
      ...customFakeIPFilter,
    ],
    // 国内引导 DNS：仅用于解析代理服务器自身域名与直连域名
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "proxy-server-nameserver": [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query",
    ],
    "direct-nameserver": [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query",
    ],
    // 海外 DoH：配合 respect-rules=true 经代理节点解析，防止本地 DNS 泄露
    nameserver: [
      "https://1.1.1.1/dns-query",
      "https://dns.google/dns-query",
    ],
    "nameserver-policy": {
      "+.lan": ["system"],
      "+.local": ["system"],
      ...customDnsPolicy,
    },
  };
  if (Object.keys(proxyServerPolicy).length > 0) {
    config.dns["proxy-server-nameserver-policy"] = proxyServerPolicy;
  }
  delete config.dns.fallback;
  delete config.dns["fallback-filter"];

  // ---------- 规则（局域网/国内直连，海外走「节点选择」） ----------
  config.rules = [
    "RULE-SET,private,DIRECT",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "RULE-SET,ads,REJECT",
    ...customDirectDomains.map((d) => `DOMAIN-SUFFIX,${d},DIRECT`),
    "DOMAIN-SUFFIX,cn,DIRECT",
    "RULE-SET,cn-domain,DIRECT",
    "RULE-SET,cn-ip,DIRECT,no-resolve",
    "GEOIP,CN,DIRECT",
    "MATCH,节点选择",
  ];

  return config;
}
