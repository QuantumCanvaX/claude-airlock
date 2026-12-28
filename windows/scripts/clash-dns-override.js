// Clash Verge Rev / Mihomo Party Global Override Script (Windows Edition)
// Ensures Clash DNS listens on 127.0.0.1:53 (or 127.0.0.1:1053 if Windows ICS/Hyper-V uses 53),
// disables IPv6 in Mihomo core, and routes overseas DoH queries via your proxy node (respect-rules: true).

function main(config) {
  config.ipv6 = false;
  config.dns = {
    ...(config.dns || {}),
    enable: true,
    // If Windows Internet Connection Sharing (ICS) / Hyper-V occupies UDP/TCP 53,
    // change "127.0.0.1:53" to "127.0.0.1:1053" — Claude Airlock detects the listen port automatically!
    listen: "127.0.0.1:53",
    ipv6: false,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "respect-rules": true,
    "fake-ip-filter": [
      "*.lan",
      "*.local",
      "*.arpa",
      "*.msftconnecttest.com",
      "*.msftncsi.com",
      "time.*.com",
      "time.windows.com",
      "ntp.*.com"
    ],
    // Domestic bootstrap DNS ONLY for resolving proxy server hostnames
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "proxy-server-nameserver": [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query"
    ],
    "direct-nameserver": [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query"
    ],
    // Overseas DoH routed via proxy (respect-rules: true) to eliminate local DNS leaks
    nameserver: [
      "https://1.1.1.1/dns-query",
      "https://dns.google/dns-query"
    ]
  };

  delete config.dns.fallback;
  delete config.dns["fallback-filter"];
  return config;
}
