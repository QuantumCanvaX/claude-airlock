//go:build !windows

package lock

import (
	"os"
)

func isFileLockedPlatform(path string) bool {
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	return (st.Mode().Perm() & 0o111) == 0
}

func setFileLockedPlatform(path string, locked bool) error {
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ErrNotFound
		}
		return err
	}
	mode := st.Mode().Perm()
	if locked {
		mode &^= 0o111
	} else {
		mode |= 0o755
	}
	return os.Chmod(path, mode)
}
