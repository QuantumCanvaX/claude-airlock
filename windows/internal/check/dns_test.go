package check

import (
	"encoding/binary"
	"testing"
)

func TestBuildAndParseDNSTXTQuery(t *testing.T) {
	q, txID, err := buildDNSTXTQuery("whoami.ds.akahelp.net")
	if err != nil {
		t.Fatalf("buildDNSTXTQuery failed: %v", err)
	}
	if len(q) < 12 {
		t.Fatalf("query too short: %d", len(q))
	}

	// Build a synthetic RFC 1035 TXT response with two TXT strings ("ns" and "198.51.100.20")
	resp := make([]byte, len(q))
	copy(resp, q)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // standard response
	binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT = 1

	// Answer: pointer to offset 12 (0xC00C), TYPE=TXT(16), CLASS=IN(1), TTL=60
	rdata := append([]byte{2, 'n', 's'}, append([]byte{13}, []byte("198.51.100.20")...)...)
	ans := []byte{
		0xC0, 0x0C,
		0x00, 16,
		0x00, 1,
		0x00, 0x00, 0x00, 60,
		byte(len(rdata) >> 8), byte(len(rdata)),
	}
	ans = append(ans, rdata...)
	resp = append(resp, ans...)

	records, err := parseDNSTXTResponse(resp, txID)
	if err != nil {
		t.Fatalf("parseDNSTXTResponse failed: %v", err)
	}
	if len(records) != 1 || records[0] != "ns 198.51.100.20" {
		t.Fatalf("unexpected TXT records: %#v", records)
	}
}
