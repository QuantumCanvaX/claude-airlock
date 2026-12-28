package lock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/logger"
)

var (
	ErrNotFound         = errors.New("未找到已安装的 Claude 桌面端或 Claude Code 终端可执行文件")
	ErrPermissionDenied = errors.New("权限不足：修改程序锁需要该文件归属当前用户或管理员权限（Microsoft Store MSIX 版请配合 Windows 防火墙规则兜底）")
)

type DiscoveredBinaries struct {
	DesktopPaths []string
	DesktopMSIX  string
	UpdateExes   []string
	CLIPaths     []string
}

// DiscoverBinaries searches standard Windows install locations for Claude Desktop, Squirrel Update.exe, and Claude Code CLI.
func DiscoverBinaries() DiscoveredBinaries {
	var res DiscoveredBinaries
	localAppData := os.Getenv("LOCALAPPDATA")
	appData := os.Getenv("APPDATA")
	home, _ := os.UserHomeDir()
	programFiles := os.Getenv("ProgramFiles")

	desktopSeen := make(map[string]struct{})
	updateSeen := make(map[string]struct{})
	cliSeen := make(map[string]struct{})

	addUnique := func(target *[]string, seen map[string]struct{}, p string) {
		if p == "" {
			return
		}
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			return
		}
		clean := filepath.Clean(p)
		key := strings.ToLower(clean)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		*target = append(*target, clean)
	}

	// 1) Claude Desktop (Squirrel installer in %LOCALAPPDATA%\AnthropicClaude\app-*\Claude.exe & stub Claude.exe)
	if localAppData != "" {
		anthropicRoot := filepath.Join(localAppData, "AnthropicClaude")
		addUnique(&res.DesktopPaths, desktopSeen, filepath.Join(anthropicRoot, "Claude.exe"))
		addUnique(&res.UpdateExes, updateSeen, filepath.Join(anthropicRoot, "Update.exe"))
		if entries, err := os.ReadDir(anthropicRoot); err == nil {
			for _, e := range entries {
				if e.IsDir() && strings.HasPrefix(strings.ToLower(e.Name()), "app-") {
					addUnique(&res.DesktopPaths, desktopSeen, filepath.Join(anthropicRoot, e.Name(), "Claude.exe"))
				}
			}
		}
		// Per-user NSIS / Electron builder install
		addUnique(&res.DesktopPaths, desktopSeen, filepath.Join(localAppData, "Programs", "Claude", "Claude.exe"))
		addUnique(&res.DesktopPaths, desktopSeen, filepath.Join(localAppData, "Programs", "claude-desktop", "Claude.exe"))
		// Detect MSIX alias if installed from Microsoft Store
		msixAlias := filepath.Join(localAppData, "Microsoft", "WindowsApps", "Claude.exe")
		if _, err := os.Stat(msixAlias); err == nil {
			res.DesktopMSIX = msixAlias
		}
	}
	if programFiles != "" {
		addUnique(&res.DesktopPaths, desktopSeen, filepath.Join(programFiles, "Claude", "Claude.exe"))
	}

	// 2) Claude Code CLI (native binary & versioned binaries & npm shims)
	if home != "" {
		addUnique(&res.CLIPaths, cliSeen, filepath.Join(home, ".local", "bin", "claude.exe"))
		versionsDir := filepath.Join(home, ".local", "share", "claude", "versions")
		if entries, err := os.ReadDir(versionsDir); err == nil {
			for _, e := range entries {
				name := e.Name()
				if strings.HasPrefix(name, ".") {
					continue
				}
				full := filepath.Join(versionsDir, name)
				if e.IsDir() {
					addUnique(&res.CLIPaths, cliSeen, filepath.Join(full, "claude.exe"))
				} else {
					addUnique(&res.CLIPaths, cliSeen, full)
				}
			}
		}
	}
	if localAppData != "" {
		addUnique(&res.CLIPaths, cliSeen, filepath.Join(localAppData, "claude", "claude.exe"))
		addUnique(&res.CLIPaths, cliSeen, filepath.Join(localAppData, "Programs", "claude", "claude.exe"))
	}
	if appData != "" {
		// Desktop embedded claude-code binaries
		ccRoot := filepath.Join(appData, "Claude", "claude-code")
		if entries, err := os.ReadDir(ccRoot); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					_ = filepath.WalkDir(filepath.Join(ccRoot, e.Name()), func(p string, d os.DirEntry, err error) error {
						if err == nil && !d.IsDir() && strings.EqualFold(d.Name(), "claude.exe") {
							addUnique(&res.CLIPaths, cliSeen, p)
						}
						return nil
					})
				}
			}
		}
		// npm global shims
		for _, shim := range []string{"claude.cmd", "claude.ps1", "claude"} {
			addUnique(&res.CLIPaths, cliSeen, filepath.Join(appData, "npm", shim))
		}
	}

	sort.Strings(res.DesktopPaths)
	sort.Strings(res.UpdateExes)
	sort.Strings(res.CLIPaths)
	return res
}

// PrimaryDesktopExecutable prefers the highest versioned app-*\Claude.exe (real Electron binary) over Squirrel stub.
func PrimaryDesktopExecutable() string {
	d := DiscoverBinaries()
	var versioned []string
	var fallback string
	for _, p := range d.DesktopPaths {
		if strings.Contains(strings.ToLower(p), string(os.PathSeparator)+"app-") {
			versioned = append(versioned, p)
		} else if fallback == "" {
			fallback = p
		}
	}
	if len(versioned) > 0 {
		sort.Strings(versioned)
		return versioned[len(versioned)-1]
	}
	if fallback != "" {
		return fallback
	}
	return d.DesktopMSIX
}

// PrimaryCLIExecutable prefers native claude.exe over npm .cmd/.ps1 shims.
func PrimaryCLIExecutable() string {
	d := DiscoverBinaries()
	for _, p := range d.CLIPaths {
		if strings.HasSuffix(strings.ToLower(p), ".exe") {
			return p
		}
	}
	for _, p := range d.CLIPaths {
		if strings.HasSuffix(strings.ToLower(p), ".cmd") {
			return p
		}
	}
	if len(d.CLIPaths) > 0 {
		return d.CLIPaths[0]
	}
	return ""
}

func IsDesktopLocked() bool {
	d := DiscoverBinaries()
	if len(d.DesktopPaths) == 0 {
		return true
	}
	for _, p := range d.DesktopPaths {
		if !IsFileLocked(p) {
			return false
		}
	}
	return true
}

func IsCLILocked() bool {
	d := DiscoverBinaries()
	if len(d.CLIPaths) == 0 {
		return true
	}
	for _, p := range d.CLIPaths {
		if !IsFileLocked(p) {
			return false
		}
	}
	return true
}

func IsLocked() bool {
	d := DiscoverBinaries()
	if len(d.DesktopPaths) == 0 && len(d.CLIPaths) == 0 {
		return false
	}
	return IsDesktopLocked() && IsCLILocked()
}

func IsFileLocked(path string) bool {
	return isFileLockedPlatform(path)
}

func SetFileLocked(path string, locked bool) error {
	return setFileLockedPlatform(path, locked)
}

func SetDesktopLocked(locked bool) error {
	d := DiscoverBinaries()
	if len(d.DesktopPaths) == 0 {
		return nil
	}
	var firstErr error
	for _, p := range d.DesktopPaths {
		if err := setFileLockedPlatform(p, locked); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		if locked {
			logger.Shared.Info(fmt.Sprintf("已锁定 Windows Claude 桌面端（共 %d 个可执行文件添加拒绝执行 ACL）", len(d.DesktopPaths)))
		} else {
			logger.Shared.Info(fmt.Sprintf("已解锁 Windows Claude 桌面端（共 %d 个可执行文件恢复执行权限）", len(d.DesktopPaths)))
		}
	}
	return firstErr
}

func SetCLILocked(locked bool, specificPath string) error {
	var targets []string
	if specificPath != "" {
		targets = []string{specificPath}
	} else {
		targets = DiscoverBinaries().CLIPaths
	}
	if len(targets) == 0 {
		return nil
	}
	var firstErr error
	for _, p := range targets {
		if err := setFileLockedPlatform(p, locked); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil && specificPath == "" {
		if locked {
			logger.Shared.Info(fmt.Sprintf("已锁定终端 claude CLI（共 %d 个入口添加拒绝执行 ACL，禁止绕过门禁运行）", len(targets)))
		} else {
			logger.Shared.Info(fmt.Sprintf("已解锁终端 claude CLI（共 %d 个入口恢复执行权限）", len(targets)))
		}
	}
	return firstErr
}

func SetLocked(locked bool) error {
	d := DiscoverBinaries()
	if len(d.DesktopPaths) == 0 && len(d.CLIPaths) == 0 {
		return ErrNotFound
	}
	var cliErr, desktopErr error
	if len(d.CLIPaths) > 0 {
		cliErr = SetCLILocked(locked, "")
	}
	if len(d.DesktopPaths) > 0 {
		desktopErr = SetDesktopLocked(locked)
	}
	if desktopErr != nil {
		return desktopErr
	}
	return cliErr
}
