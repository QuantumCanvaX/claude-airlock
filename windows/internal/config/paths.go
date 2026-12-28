package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
)

// GuardPaths holds all runtime storage locations for config, score cache, logs, caches, and WebView2 data.
type GuardPaths struct {
	AppDataDir     string
	LogsDir        string
	CachesDir      string
	WebViewDataDir string
	RunTempDir     string
	IsPortable     bool
}

func (p GuardPaths) ConfigPath() string     { return filepath.Join(p.AppDataDir, "config.json") }
func (p GuardPaths) ScoreCachePath() string { return filepath.Join(p.AppDataDir, "score-cache.json") }
func (p GuardPaths) LogPath() string        { return filepath.Join(p.LogsDir, "claude-guard.log") }

// MakePortablePaths constructs a self-contained green/portable storage layout under <baseDir>/data.
func MakePortablePaths(baseDir string) GuardPaths {
	root := filepath.Join(filepath.Clean(baseDir), "data")
	return GuardPaths{
		AppDataDir:     root,
		LogsDir:        filepath.Join(root, "logs"),
		CachesDir:      filepath.Join(root, "caches"),
		WebViewDataDir: filepath.Join(root, "WebView2"),
		IsPortable:     true,
	}
}

// DetectPortableDir returns the executable directory if a .portable / portable.txt marker
// or a sibling data/ directory exists next to exePath.
func DetectPortableDir(exePath string) (string, bool) {
	if exePath == "" {
		return "", false
	}
	dir := filepath.Dir(exePath)
	for _, marker := range []string{".portable", "portable.txt"} {
		if st, err := os.Stat(filepath.Join(dir, marker)); err == nil && !st.IsDir() {
			return dir, true
		}
	}
	if st, err := os.Stat(filepath.Join(dir, "data")); err == nil && st.IsDir() {
		return dir, true
	}
	return "", false
}

// EnablePortableMode switches live & current storage paths to <exeDir>/data (zero AppData / zero Registry writes).
func EnablePortableMode(baseDir string) GuardPaths {
	p := MakePortablePaths(baseDir)
	pathsMu.Lock()
	livePaths = p
	currentPaths = p
	pathsMu.Unlock()
	return p
}

var (
	pathsMu          sync.RWMutex
	livePaths        = defaultLivePaths()
	currentPaths     = livePaths
	writeProtectLive = false
)

func LivePaths() GuardPaths {
	return livePaths
}

func CurrentPaths() GuardPaths {
	pathsMu.RLock()
	defer pathsMu.RUnlock()
	return currentPaths
}

func SetCurrentPaths(p GuardPaths) {
	pathsMu.Lock()
	currentPaths = p
	pathsMu.Unlock()
}

func SetWriteProtectLivePaths(enabled bool) {
	pathsMu.Lock()
	writeProtectLive = enabled
	pathsMu.Unlock()
}

func IsWriteProtected(targetPath string) bool {
	pathsMu.RLock()
	protect := writeProtectLive
	live := livePaths
	pathsMu.RUnlock()
	if !protect {
		return false
	}
	cleanTarget := filepath.Clean(targetPath)
	liveApp := filepath.Clean(live.AppDataDir)
	liveLogs := filepath.Clean(live.LogsDir)
	liveCaches := filepath.Clean(live.CachesDir)
	for _, base := range []string{liveApp, liveLogs, liveCaches} {
		if base == "" {
			continue
		}
		if strings.EqualFold(cleanTarget, base) || strings.HasPrefix(strings.ToLower(cleanTarget), strings.ToLower(base+string(os.PathSeparator))) {
			return true
		}
	}
	return false
}

func MakeIsolatedTempRun(runID string) (GuardPaths, error) {
	if runID == "" {
		runID = rt.NewID()[:8]
	}
	root := filepath.Join(os.TempDir(), "claude-airlock-run-"+runID)
	appDir := filepath.Join(root, "app-data")
	logsDir := filepath.Join(root, "logs")
	cachesDir := filepath.Join(root, "caches")
	wvDir := filepath.Join(root, "webview2")
	for _, d := range []string{root, appDir, logsDir, cachesDir, wvDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return GuardPaths{}, err
		}
	}
	rt.Shared.RegisterTempDir(root)
	return GuardPaths{
		AppDataDir:     appDir,
		LogsDir:        logsDir,
		CachesDir:      cachesDir,
		WebViewDataDir: wvDir,
		RunTempDir:     root,
	}, nil
}

func CleanupTempRun(p GuardPaths) {
	if p.RunTempDir == "" {
		return
	}
	_ = os.RemoveAll(p.RunTempDir)
	rt.Shared.UnregisterTempDir(p.RunTempDir)
}

// WriteAtomicPrivate atomically writes data to targetPath with user-only permissions/ACL.
func WriteAtomicPrivate(targetPath string, data []byte) error {
	if IsWriteProtected(targetPath) {
		return fmt.Errorf("目标路径处于写保护状态，禁止写入：%s", targetPath)
	}
	dir := filepath.Dir(targetPath)
	if IsWriteProtected(dir) {
		return fmt.Errorf("目标目录处于写保护状态，禁止写入：%s", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf(".%s.tmp.%s", filepath.Base(targetPath), rt.NewID()[:12]))
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	moved := false
	defer func() {
		if !moved {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := hardenPrivateFileACL(tmpPath); err != nil {
		return err
	}
	if err := atomicReplaceFile(tmpPath, targetPath); err != nil {
		return err
	}
	moved = true
	return nil
}
