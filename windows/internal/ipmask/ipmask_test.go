package ipmask

import (
	"strings"
	"testing"
)

func TestMaskPublicIPsAndCIDR(t *testing.T) {
	in := "public 203.0.113.209 local 127.0.0.1 lan 192.168.10.2 fake 198.18.0.1 ts 14:22:08 v6 2606:4700:4700::1111 link fe80::1"
	got := MaskPublicIPs(in)
	for _, want := range []string{"***.***.113.209", "127.0.0.1", "192.168.10.2", "198.18.0.1", "14:22:08", "****:****:4700::1111", "fe80::1"} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %q in %q", want, got)
		}
	}
	if strings.Contains(got, "203.0.113") || strings.Contains(got, "2606:4700") {
		t.Errorf("raw public IP leaked in %q", got)
	}
	if !IPv4InCIDR("203.0.113.209", "203.0.113.0/24") {
		t.Errorf("expected 203.0.113.209 in 203.0.113.0/24")
	}
	if IPv4InCIDR("198.51.100.1", "203.0.113.0/24") {
		t.Errorf("unexpected CIDR match")
	}
}
