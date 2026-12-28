package logger

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/config"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/ipmask"
)

type sanitizeRule struct {
	re   *regexp.Regexp
	repl string
}

var sanitizeRules = []sanitizeRule{
	// 0. Embedded URL userinfo credentials
	{regexp.MustCompile(`(https?://)[^\s"'<>/@]+@`), `${1}***REDACTED***@`},
	// 1. URL query strings
	{regexp.MustCompile(`(https?://[^\s"'<>?]+)\?[^\s"'<>]+`), `${1}?***REDACTED***`},
	// 1b. Subscription token path segments (/sub-xxxx, /subscribe/xxxx)
	{regexp.MustCompile(`(https?://[^/\s"'<>]+/(?:sub(?:scribe)?[-_/]))[A-Za-z0-9._-]{6,}`), `${1}***REDACTED***`},
	// 2. Authorization Bearer/Basic headers & standalone Bearer/Basic tokens
	{regexp.MustCompile(`(?i)(?:(authorization\s*[:=]\s*)(?:bearer|basic)\s+|(\b(?:bearer|basic)\s+))[^\s,;\"'\}]{3,}`), `${1}${2}***REDACTED***`},
	// 3. Sensitive key=value or key: value pairs
	{regexp.MustCompile(`(?i)(token|secret|password|passwd|uuid|authorization|api[_-]?key|x-api-key|cookie|session[_-]?id)\s*[:=]\s*[^\s,;\"'\}]{3,}`), `${1}=***REDACTED***`},
}

// Sanitize redacts URL credentials/queries/tokens, Bearer/Basic secrets, API keys,
// public IPv4/IPv6 addresses, and the current user's home directory path.
func Sanitize(text string) string {
	out := text
	for _, r := range sanitizeRules {
		out = r.re.ReplaceAllString(out, r.repl)
	}
	out = ipmask.MaskPublicIPs(out)
	if home, err := os.UserHomeDir(); err == nil && home != "" && home != "/" && home != `\` {
		out = strings.ReplaceAll(out, home, "~")
		slashHome := filepath.ToSlash(home)
		if slashHome != home {
			out = strings.ReplaceAll(out, slashHome, "~")
		}
	}
	return out
}

type GuardLogger struct {
	mu sync.Mutex
}

var Shared = &GuardLogger{}

func (l *GuardLogger) LogPath() string {
	return config.CurrentPaths().LogPath()
}

func (l *GuardLogger) Log(level, message string) {
	safeMsg := Sanitize(message)
	ts := time.Now().Format("2006-01-02T15:04:05.000-07:00")
	line := fmt.Sprintf("[%s] [%s] %s\r\n", ts, level, safeMsg)

	target := config.CurrentPaths().LogPath()
	l.mu.Lock()
	defer l.mu.Unlock()

	if config.IsWriteProtected(target) {
		return
	}
	dir := filepath.Dir(target)
	if config.IsWriteProtected(dir) {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
}

func (l *GuardLogger) Info(msg string)  { l.Log("INFO", msg) }
func (l *GuardLogger) Warn(msg string)  { l.Log("WARN", msg) }
func (l *GuardLogger) Error(msg string) { l.Log("ERROR", msg) }
