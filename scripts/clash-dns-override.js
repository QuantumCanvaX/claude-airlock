// Clash Verge Rev Global Merge / Override Script (Script.js)
// Ensures Clash DNS listens on 127.0.0.1:53 with respect-rules: true,
// prevents IPv6 leaks, and routes overseas DoH queries through your proxy node.

function main(config) {
  config.ipv6 = false;
  const origDns = config.dns && typeof config.dns === "object" ? config.dns : {};
  const proxyServerPolicy = {
    ...(origDns["nameserver-policy"] && typeof origDns["nameserver-policy"] === "object"
      ? origDns["nameserver-policy"]
      : {}),
    ...(origDns["proxy-server-nameserver-policy"] &&
    typeof origDns["proxy-server-nameserver-policy"] === "object"
      ? origDns["proxy-server-nameserver-policy"]
      : {}),
  };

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
    ],
    // Domestic bootstrap DNS ONLY for resolving proxy server domain itself
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "proxy-server-nameserver": [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query",
    ],
    "direct-nameserver": [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query",
    ],
    // Overseas DoH routed via proxy (respect-rules: true) to avoid local DNS leaks
    nameserver: [
      "https://1.1.1.1/dns-query",
      "https://dns.google/dns-query",
    ],
    "nameserver-policy": {
      "+.lan": ["system"],
      "+.local": ["system"],
    },
  };
  if (Object.keys(proxyServerPolicy).length > 0) {
    config.dns["proxy-server-nameserver-policy"] = proxyServerPolicy;
  }

  delete config.dns.fallback;
  delete config.dns["fallback-filter"];
  return config;
}
