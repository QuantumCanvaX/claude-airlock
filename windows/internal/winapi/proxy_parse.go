package winapi

import (
	"strconv"
	"strings"
)

// ParseWinProxyServer parses Windows WinINet ProxyEnable + ProxyServer registry values.
// Handles both single-server form ("127.0.0.1:7897", "http://127.0.0.1:7897") and
// per-scheme form ("http=127.0.0.1:7897;https=127.0.0.1:7897;socks=127.0.0.1:7897").
func ParseWinProxyServer(enabled bool, raw string) SystemProxyConfig {
	cfg := SystemProxyConfig{
		Enabled:   enabled,
		RawServer: strings.TrimSpace(raw),
	}
	if !enabled || cfg.RawServer == "" {
		return cfg
	}

	if strings.Contains(cfg.RawServer, "=") {
		parts := strings.Split(cfg.RawServer, ";")
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				continue
			}
			scheme := strings.ToLower(strings.TrimSpace(kv[0]))
			host, port, ok := parseHostPortValue(kv[1])
			if !ok {
				continue
			}
			switch scheme {
			case "http":
				cfg.HTTPHost = host
				cfg.HTTPPort = port
			case "https":
				cfg.HTTPSHost = host
				cfg.HTTPSPort = port
			}
		}
		return cfg
	}

	if host, port, ok := parseHostPortValue(cfg.RawServer); ok {
		cfg.HTTPHost = host
		cfg.HTTPPort = port
		cfg.HTTPSHost = host
		cfg.HTTPSPort = port
	}
	return cfg
}

func parseHostPortValue(v string) (string, int, bool) {
	s := strings.TrimSpace(v)
	for _, prefix := range []string{"http://", "https://", "socks5://", "socks://"} {
		if strings.HasPrefix(strings.ToLower(s), prefix) {
			s = s[len(prefix):]
			break
		}
	}
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	colon := strings.LastIndexByte(s, ':')
	if colon <= 0 || colon >= len(s)-1 {
		return "", 0, false
	}
	host := strings.TrimSpace(s[:colon])
	port, err := strconv.Atoi(strings.TrimSpace(s[colon+1:]))
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	return host, port, true
}
