package check

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
)

// QueryDNSTXT executes a pure-Go RFC 1035 DNS TXT query directly against host:port (zero external dig.exe dependency!).
func QueryDNSTXT(host string, port int, proto rt.TransportProto, domain string, timeout time.Duration) ([]string, error) {
	if proto != rt.ProtoUDP && proto != rt.ProtoTCP {
		proto = rt.ProtoUDP
	}
	if err := rt.Shared.ValidateConnect(host, port, proto, rt.TargetDNSServer); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}

	req, txID, err := buildDNSTXTQuery(domain)
	if err != nil {
		return nil, err
	}

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	var resp []byte

	if proto == rt.ProtoUDP {
		conn, err := net.DialTimeout("udp", addr, timeout)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(req); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		resp = buf[:n]
	} else {
		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		lenPrefix := make([]byte, 2)
		binary.BigEndian.PutUint16(lenPrefix, uint16(len(req)))
		if _, err := conn.Write(append(lenPrefix, req...)); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, lenPrefix); err != nil {
			return nil, err
		}
		msgLen := int(binary.BigEndian.Uint16(lenPrefix))
		if msgLen <= 0 || msgLen > 65535 {
			return nil, errors.New("invalid DNS TCP response length")
		}
		resp = make([]byte, msgLen)
		if _, err := io.ReadFull(conn, resp); err != nil {
			return nil, err
		}
	}

	return parseDNSTXTResponse(resp, txID)
}

func buildDNSTXTQuery(domain string) ([]byte, uint16, error) {
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txID := binary.BigEndian.Uint16(idBytes[:])

	// Header (12 bytes): ID, Flags=0x0100 (RD=1), QDCOUNT=1
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100)
	binary.BigEndian.PutUint16(pkt[4:6], 1)

	labels := strings.Split(strings.TrimSuffix(strings.TrimSpace(domain), "."), ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, 0, fmt.Errorf("invalid DNS label in %q", domain)
		}
		pkt = append(pkt, byte(len(lbl)))
		pkt = append(pkt, []byte(lbl)...)
	}
	pkt = append(pkt, 0) // Root terminator
	// QTYPE = TXT (16), QCLASS = IN (1)
	pkt = append(pkt, 0, 16, 0, 1)
	return pkt, txID, nil
}

func parseDNSTXTResponse(pkt []byte, expectedID uint16) ([]string, error) {
	if len(pkt) < 12 {
		return nil, errors.New("DNS response too short")
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != expectedID {
		return nil, errors.New("DNS transaction ID mismatch")
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))

	off := 12
	// Skip questions
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(pkt, off)
		if err != nil {
			return nil, err
		}
		off = next + 4 // QTYPE + QCLASS
		if off > len(pkt) {
			return nil, errors.New("DNS question truncated")
		}
	}

	var out []string
	for i := 0; i < anCount; i++ {
		next, err := skipDNSName(pkt, off)
		if err != nil {
			return nil, err
		}
		off = next
		if off+10 > len(pkt) {
			return nil, errors.New("DNS answer header truncated")
		}
		rType := binary.BigEndian.Uint16(pkt[off : off+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdLen > len(pkt) {
			return nil, errors.New("DNS rdata truncated")
		}
		rdata := pkt[off : off+rdLen]
		off += rdLen

		if rType == 16 { // TXT
			var parts []string
			pos := 0
			for pos < len(rdata) {
				strLen := int(rdata[pos])
				pos++
				if pos+strLen > len(rdata) {
					break
				}
				parts = append(parts, string(rdata[pos:pos+strLen]))
				pos += strLen
			}
			if len(parts) > 0 {
				out = append(out, strings.Join(parts, " "))
			}
		}
	}
	return out, nil
}

func skipDNSName(pkt []byte, off int) (int, error) {
	for i := 0; i < 128; i++ {
		if off >= len(pkt) {
			return 0, errors.New("DNS name out of bounds")
		}
		l := pkt[off]
		if l == 0 {
			return off + 1, nil
		}
		if (l & 0xC0) == 0xC0 {
			if off+1 >= len(pkt) {
				return 0, errors.New("DNS pointer out of bounds")
			}
			return off + 2, nil
		}
		off += 1 + int(l)
	}
	return 0, errors.New("DNS name pointer loop")
}
