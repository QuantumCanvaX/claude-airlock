//go:build !windows

package winapi

import (
	"errors"
	"net"
	"os"
	"syscall"
	"time"
)

type noopJob struct{}

func (noopJob) AssignPID(pid uint32) error     { return nil }
func (noopJob) Terminate(exitCode uint32) error { return nil }
func (noopJob) Close() error                    { return nil }

func dialNamedPipePlatform(pipePath string, timeout time.Duration) (net.Conn, error) {
	return nil, errors.New("named pipes are only supported on Windows")
}

func listNamedPipesPlatform() ([]string, error) {
	return nil, nil
}

func listProcessesPlatform() ([]ProcessInfo, error) {
	return nil, nil
}

func isPIDAlivePlatform(pid uint32) bool {
	if pid == 0 {
		return false
	}
	p, err := os.FindProcess(int(pid))
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

func waitProcessExitPlatform(pid uint32, stopCh <-chan struct{}) bool {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if !isPIDAlivePlatform(pid) {
			return true
		}
		select {
		case <-stopCh:
			return false
		case <-ticker.C:
		}
	}
}

func suspendProcessPlatform(pid uint32) error {
	return syscall.Kill(int(pid), syscall.SIGSTOP)
}

func terminateProcessPlatform(pid uint32, exitCode uint32) error {
	return syscall.Kill(int(pid), syscall.SIGKILL)
}

func newKillOnCloseJobPlatform() (JobHandle, error) {
	return noopJob{}, nil
}

func readSystemProxyPlatform() (SystemProxyConfig, error) {
	return SystemProxyConfig{}, nil
}

func watchSystemProxyRegistryPlatform(stopCh <-chan struct{}, onChange func()) {
	<-stopCh
}

func inspectWindowsFirewallPlatform() (FirewallStatus, error) {
	return FirewallStatus{}, nil
}

func openTargetPlatform(target string) error {
	return nil
}

func runElevatedPowerShellPlatform(scriptPath string, args ...string) error {
	return errors.New("elevation only available on Windows")
}

func pickFolderDialogPlatform(title, initialDir string) (string, bool) {
	return "", false
}

func setWindowDarkModePlatform(hwnd uintptr, dark bool) {}

func initialWindowMetricsPlatform(logicalW, logicalH int) (uint, uint) {
	return uint(logicalW), uint(logicalH)
}

func adjustAndCenterWindowForDPIPlatform(hwnd uintptr, logicalClientW, logicalClientH, minLogicalClientW, minLogicalClientH int) (int, int) {
	return minLogicalClientW, minLogicalClientH
}

func sendDesktopAlertPlatform(title, message string) {}

func bringProcessWindowToFrontPlatform(pid uint32) bool { return false }
