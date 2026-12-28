package ipmask

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	ipv4Regex          = regexp.MustCompile(`(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})`)
	ipv6CandidateRegex = regexp.MustCompile(`([0-9a-fA-F:]{2,39})(%[A-Za-z0-9_.-]+)?(/\d{1,3})?`)
)

// MaskPublicIPs masks the first two octets of any public IPv4 (e.g. 203.0.113.209 -> ***.***.113.209)
// and first two hextets of real public IPv6 (verified via netip.ParseAddr after stripping /prefix and %zone),
// while preserving loopback, RFC1918, link-local, ULA, 198.18.x.x fake-ip, and timestamps (12:18:24).
func MaskPublicIPs(text string) string {
	out := maskIPv4(text)
	out = maskIPv6(out)
	return out
}

func isIPv4BoundaryChar(b byte) bool {
	return (b >= '0' && b <= '9') || b == '.'
}

func maskIPv4(text string) string {
	locs := ipv4Regex.FindAllStringSubmatchIndex(text, -1)
	if len(locs) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if start > 0 && isIPv4BoundaryChar(text[start-1]) {
			continue
		}
		if end < len(text) && isIPv4BoundaryChar(text[end]) {
			continue
		}
		o1, err1 := strconv.Atoi(text[loc[2]:loc[3]])
		o2, err2 := strconv.Atoi(text[loc[4]:loc[5]])
		o3, err3 := strconv.Atoi(text[loc[6]:loc[7]])
		o4, err4 := strconv.Atoi(text[loc[8]:loc[9]])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil ||
			o1 < 0 || o1 > 255 || o2 < 0 || o2 > 255 || o3 < 0 || o3 > 255 || o4 < 0 || o4 > 255 {
			continue
		}
		if IsLocalOrPrivateIPv4(o1, o2) {
			continue
		}
		b.WriteString(text[last:start])
		fmt.Fprintf(&b, "***.***.%d.%d", o3, o4)
		last = end
	}
	b.WriteString(text[last:])
	return b.String()
}

func isIPv6BoundaryChar(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') || b == ':'
}

func maskIPv6(text string) string {
	locs := ipv6CandidateRegex.FindAllStringSubmatchIndex(text, -1)
	if len(locs) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if start > 0 && isIPv6BoundaryChar(text[start-1]) {
			continue
		}
		if end < len(text) && isIPv6BoundaryChar(text[end]) {
			continue
		}
		core := text[loc[2]:loc[3]]
		if !strings.Contains(core, ":") {
			continue
		}
		zone := ""
		if loc[4] >= 0 && loc[5] >= 0 {
			zone = text[loc[4]:loc[5]]
		}
		prefix := ""
		if loc[6] >= 0 && loc[7] >= 0 {
			prefix = text[loc[6]:loc[7]]
			pNum, err := strconv.Atoi(prefix[1:])
			if err != nil || pNum < 0 || pNum > 128 {
				continue
			}
		}
		addr, err := netip.ParseAddr(core)
		if err != nil || !addr.Is6() {
			continue
		}
		if IsLocalOrPrivateIPv6(addr) {
			continue
		}
		maskedCore := maskValidatedIPv6Core(core, addr)
		b.WriteString(text[last:start])
		b.WriteString(maskedCore)
		b.WriteString(zone)
		b.WriteString(prefix)
		last = end
	}
	b.WriteString(text[last:])
	return b.String()
}

func maskValidatedIPv6Core(core string, addr netip.Addr) string {
	if !strings.HasPrefix(core, "::") {
		if c1 := strings.IndexByte(core, ':'); c1 >= 0 {
			if c1+1 < len(core) && core[c1+1] == ':' {
				return "****:****" + core[c1:]
			}
			if c2Off := strings.IndexByte(core[c1+1:], ':'); c2Off >= 0 {
				c2 := c1 + 1 + c2Off
				return "****:****" + core[c2:]
			}
		}
	}
	raw := addr.As16()
	groups := make([]string, 0, 6)
	for i := 4; i < 16; i += 2 {
		v := (uint16(raw[i]) << 8) | uint16(raw[i+1])
		groups = append(groups, strconv.FormatUint(uint64(v), 16))
	}
	return "****:****:" + strings.Join(groups, ":")
}

// IsLocalOrPrivateIPv4 returns true for loopback, RFC1918, link-local, 0.x.x.x, and 198.18.x.x fake-ip.
func IsLocalOrPrivateIPv4(o1, o2 int) bool {
	if o1 == 127 || o1 == 10 || o1 == 0 {
		return true
	}
	if o1 == 192 && o2 == 168 {
		return true
	}
	if o1 == 172 && o2 >= 16 && o2 <= 31 {
		return true
	}
	if o1 == 169 && o2 == 254 {
		return true
	}
	if o1 == 198 && o2 == 18 {
		return true
	}
	return false
}

// IsLocalOrPrivateIPv6 returns true for ::, ::1, fe80::/10 (link-local), and fc00::/7 (ULA).
func IsLocalOrPrivateIPv6(addr netip.Addr) bool {
	if !addr.Is6() {
		return false
	}
	b := addr.As16()
	first15Zero := true
	for i := 0; i < 15; i++ {
		if b[i] != 0 {
			first15Zero = false
			break
		}
	}
	if first15Zero && (b[15] == 0 || b[15] == 1) {
		return true
	}
	// fe80::/10
	if b[0] == 0xfe && (b[1]&0xc0) == 0x80 {
		return true
	}
	// fc00::/7
	if (b[0] & 0xfe) == 0xfc {
		return true
	}
	return false
}

// IsValidIPv4 checks whether ip is a strict dotted-quad IPv4 address.
func IsValidIPv4(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	return err == nil && addr.Is4()
}

// IPv4InCIDR checks if ipv4Str belongs to cidrStr.
func IPv4InCIDR(ipv4Str, cidrStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipv4Str))
	if err != nil || !addr.Is4() {
		return false
	}
	prefix, err := netip.ParsePrefix(strings.TrimSpace(cidrStr))
	if err != nil || !prefix.Addr().Is4() {
		return false
	}
	return prefix.Contains(addr)
}
