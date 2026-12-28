//go:build !windows

package config

import (
	"os"
	"path/filepath"
)

func defaultLivePaths() GuardPaths {
	if exe, err := os.Executable(); err == nil {
		if dir, ok := DetectPortableDir(exe); ok {
			return MakePortablePaths(dir)
		}
	}
	home, _ := os.UserHomeDir()
	root := filepath.Join(home, ".config", "claude-airlock-windows-dev")
	return GuardPaths{
		AppDataDir:     root,
		LogsDir:        filepath.Join(root, "logs"),
		CachesDir:      filepath.Join(root, "caches"),
		WebViewDataDir: filepath.Join(root, "webview2"),
		IsPortable:     false,
	}
}

func hardenPrivateFileACL(path string) error {
	return os.Chmod(path, 0o600)
}

func atomicReplaceFile(src, dst string) error {
	return os.Rename(src, dst)
}
