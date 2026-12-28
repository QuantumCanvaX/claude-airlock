package clash

import (
	"testing"

	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
)

func TestExtractStringAndParseHostPort(t *testing.T) {
	yamlText := `
mixed-port: 7897 # clash verge port
external-controller: '127.0.0.1:9097'
secret: null
other-empty: ~
quoted-secret: "abc#123"
commented: 127.0.0.1:9090 # inline comment
`
	if port, ok := extractInt("mixed-port", yamlText); !ok || port != 7897 {
		t.Fatalf("expected mixed-port=7897, got %d (%v)", port, ok)
	}
	if ctrl, ok := extractString("external-controller", yamlText); !ok || ctrl != "127.0.0.1:9097" {
		t.Fatalf("expected external-controller=127.0.0.1:9097, got %q (%v)", ctrl, ok)
	}
	if sec, ok := extractString("secret", yamlText); ok || sec != "" {
		t.Fatalf("expected null secret to be empty, got %q (%v)", sec, ok)
	}
	if tilde, ok := extractString("other-empty", yamlText); ok || tilde != "" {
		t.Fatalf("expected ~ to be empty, got %q (%v)", tilde, ok)
	}
	if qs, ok := extractString("quoted-secret", yamlText); !ok || qs != "abc#123" {
		t.Fatalf("expected quoted-secret=abc#123, got %q (%v)", qs, ok)
	}
	if c, ok := extractString("commented", yamlText); !ok || c != "127.0.0.1:9090" {
		t.Fatalf("expected commented=127.0.0.1:9090, got %q (%v)", c, ok)
	}
	if h, p, ok := parseHostPort("http://0.0.0.0:9097/"); !ok || h != "127.0.0.1" || p != 9097 {
		t.Fatalf("expected 127.0.0.1:9097 from http URL, got %s:%d (%v)", h, p, ok)
	}
}

func TestCollectWindowsControllerCandidatesExcludesServicePipe(t *testing.T) {
	yamlText := `
external-controller: 127.0.0.1:9097
secret: my-secret
`
	cands := collectWindowsControllerCandidates(
		[]string{yamlText},
		[]string{`\\.\pipe\verge-mihomo`},
	)
	if len(cands) < 2 {
		t.Fatalf("expected multiple controller candidates, got %+v", cands)
	}
	for _, c := range cands {
		if c.Path == `\\.\pipe\clash-verge-service` {
			t.Fatalf("must never probe clash-verge-service management IPC pipe as Mihomo controller")
		}
	}
	foundPipe := false
	foundTCPWithSecret := false
	foundTCPNoSecret := false
	for _, c := range cands {
		if c.Kind == rt.ControllerNamedPipe && c.Path == `\\.\pipe\verge-mihomo` {
			foundPipe = true
		}
		if c.Kind == rt.ControllerTCP && c.Host == "127.0.0.1" && c.Port == 9097 && c.Secret == "my-secret" {
			foundTCPWithSecret = true
		}
		if c.Kind == rt.ControllerTCP && c.Host == "127.0.0.1" && c.Port == 9097 && c.Secret == "" {
			foundTCPNoSecret = true
		}
	}
	if !foundPipe || !foundTCPWithSecret || !foundTCPNoSecret {
		t.Fatalf("missing expected candidates: pipe=%v tcpSecret=%v tcpNoSecret=%v all=%+v",
			foundPipe, foundTCPWithSecret, foundTCPNoSecret, cands)
	}
}
