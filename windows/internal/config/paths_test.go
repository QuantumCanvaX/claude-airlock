package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPortableModeDetectionAndWriteProtection(t *testing.T) {
	tmp := t.TempDir()
	fakeExe := filepath.Join(tmp, "ClaudeAirlock.exe")

	// 1. Neither .portable nor data/ exists -> not portable
	if _, ok := DetectPortableDir(fakeExe); ok {
		t.Fatalf("expected non-portable when no marker or data dir exists")
	}

	// 2. Create .portable marker -> detected as portable
	marker := filepath.Join(tmp, ".portable")
	if err := os.WriteFile(marker, []byte("green"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, ok := DetectPortableDir(fakeExe)
	if !ok || dir != tmp {
		t.Fatalf("expected portable dir=%q, got %q (ok=%v)", tmp, dir, ok)
	}

	// 3. Remove marker, create data/ directory -> still detected as portable
	_ = os.Remove(marker)
	if err := os.MkdirAll(filepath.Join(tmp, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	dir2, ok2 := DetectPortableDir(fakeExe)
	if !ok2 || dir2 != tmp {
		t.Fatalf("expected portable detection via data/ dir")
	}

	// 4. MakePortablePaths puts all subpaths inside <dir>/data
	p := MakePortablePaths(tmp)
	if !p.IsPortable {
		t.Fatalf("expected IsPortable=true")
	}
	if p.ConfigPath() != filepath.Join(tmp, "data", "config.json") {
		t.Fatalf("unexpected portable config path: %s", p.ConfigPath())
	}
	if p.LogPath() != filepath.Join(tmp, "data", "logs", "claude-guard.log") {
		t.Fatalf("unexpected portable log path: %s", p.LogPath())
	}
	if p.WebViewDataDir != filepath.Join(tmp, "data", "WebView2") {
		t.Fatalf("unexpected portable WebView2 path: %s", p.WebViewDataDir)
	}
}
