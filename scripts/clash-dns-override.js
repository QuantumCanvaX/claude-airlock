// Clash Verge Rev Global Merge / Override Script (Script.js)
// Ensures Clash DNS listens on 127.0.0.1:53 with respect-rules: true,
// prevents IPv6 leaks, and routes overseas DoH queries through your proxy node.

function main(config) {
  config.ipv6 = false;
  config.dns = {
    ...(config.dns || {}),
    enable: true,
    listen: "127.0.0.1:53",
    ipv6: false,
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
  };

  delete config.dns.fallback;
  delete config.dns["fallback-filter"];
  return config;
}
