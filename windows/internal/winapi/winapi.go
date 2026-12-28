package winapi

import (
	"net"
	"time"
)

type ProcessInfo struct {
	PID       uint32
	ParentPID uint32
	ExeName   string
	FullPath  string
}

type SystemProxyConfig struct {
	Enabled   bool
	HTTPHost  string
	HTTPPort  int
	HTTPSHost string
	HTTPSPort int
	RawServer string
}

type FirewallStatus struct {
	ServiceRunning bool
	DomainEnabled  bool
	PrivateEnabled bool
	PublicEnabled  bool
	AirlockRules   []string // Enabled rule names/specs under ClaudeAirlock-ZeroDirect group
	RuleCount      int
	HasBlockNonLB  bool
	HasBlockUpdate bool
}

// JobHandle wraps a Windows Job Object (or no-op on non-Windows).
type JobHandle interface {
	AssignPID(pid uint32) error
	Terminate(exitCode uint32) error
	Close() error
}

// DialNamedPipe connects to a Windows Named Pipe (e.g. \\.\pipe\verge-mihomo).
func DialNamedPipe(pipePath string, timeout time.Duration) (net.Conn, error) {
	return dialNamedPipePlatform(pipePath, timeout)
}

// ListNamedPipes enumerates currently active Windows Named Pipe names under \\.\pipe\ (zero subprocesses, zero elevation).
func ListNamedPipes() ([]string, error) {
	return listNamedPipesPlatform()
}

func ListProcesses() ([]ProcessInfo, error) {
	return listProcessesPlatform()
}

func IsPIDAlive(pid uint32) bool {
	return isPIDAlivePlatform(pid)
}

func WaitProcessExit(pid uint32, stopCh <-chan struct{}) bool {
	return waitProcessExitPlatform(pid, stopCh)
}

func SuspendProcess(pid uint32) error {
	return suspendProcessPlatform(pid)
}

func TerminateProcess(pid uint32, exitCode uint32) error {
	return terminateProcessPlatform(pid, exitCode)
}

func NewKillOnCloseJob() (JobHandle, error) {
	return newKillOnCloseJobPlatform()
}

func ReadSystemProxy() (SystemProxyConfig, error) {
	return readSystemProxyPlatform()
}

// WatchSystemProxyRegistry calls onChange whenever WinINet Internet Settings change, until stopCh closes.
func WatchSystemProxyRegistry(stopCh <-chan struct{}, onChange func()) {
	watchSystemProxyRegistryPlatform(stopCh, onChange)
}

func InspectWindowsFirewall() (FirewallStatus, error) {
	return inspectWindowsFirewallPlatform()
}

func OpenTarget(target string) error {
	return openTargetPlatform(target)
}

func RunElevatedPowerShell(scriptPath string, args ...string) error {
	return runElevatedPowerShellPlatform(scriptPath, args...)
}

func PickFolderDialog(title, initialDir string) (string, bool) {
	return pickFolderDialogPlatform(title, initialDir)
}

func SetWindowDarkMode(hwnd uintptr, dark bool) {
	setWindowDarkModePlatform(hwnd, dark)
}

// InitialWindowMetrics returns pre-scaled outer window dimensions using system DPI before CreateWindowExW.
func InitialWindowMetrics(logicalW, logicalH int) (uint, uint) {
	return initialWindowMetricsPlatform(logicalW, logicalH)
}

// AdjustAndCenterWindowForDPI resizes and centers hwnd for its monitor's PerMonitorV2 DPI & work area,
// returning the DPI-scaled physical minimum track size (minW, minH) for WM_GETMINMAXINFO.
func AdjustAndCenterWindowForDPI(hwnd uintptr, logicalClientW, logicalClientH, minLogicalClientW, minLogicalClientH int) (int, int) {
	return adjustAndCenterWindowForDPIPlatform(hwnd, logicalClientW, logicalClientH, minLogicalClientW, minLogicalClientH)
}

func SendDesktopAlert(title, message string) {
	sendDesktopAlertPlatform(title, message)
}

func BringProcessWindowToFront(pid uint32) bool {
	return bringProcessWindowToFrontPlatform(pid)
}
