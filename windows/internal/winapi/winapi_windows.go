//go:build windows

package winapi

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modNtdll    = windows.NewLazySystemDLL("ntdll.dll")
	modShell32  = windows.NewLazySystemDLL("shell32.dll")
	modDwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modAdvapi32 = windows.NewLazySystemDLL("advapi32.dll")

	procNtSuspendProcess     = modNtdll.NewProc("NtSuspendProcess")
	procShellExecuteW        = modShell32.NewProc("ShellExecuteW")
	procDwmSetWindowAttr     = modDwmapi.NewProc("DwmSetWindowAttribute")
	procEnumWindows          = modUser32.NewProc("EnumWindows")
	procGetWindowThreadPID   = modUser32.NewProc("GetWindowThreadProcessId")
	procIsWindowVisible      = modUser32.NewProc("IsWindowVisible")
	procShowWindow           = modUser32.NewProc("ShowWindow")
	procSetForegroundWindow  = modUser32.NewProc("SetForegroundWindow")
	procGetDpiForSystem      = modUser32.NewProc("GetDpiForSystem")
	procGetDpiForWindow      = modUser32.NewProc("GetDpiForWindow")
	procGetWindowLongW       = modUser32.NewProc("GetWindowLongW")
	procAdjustWindowRectEx   = modUser32.NewProc("AdjustWindowRectEx")
	procAdjustWindowRectDpi  = modUser32.NewProc("AdjustWindowRectExForDpi")
	procMonitorFromWindow    = modUser32.NewProc("MonitorFromWindow")
	procGetMonitorInfoW      = modUser32.NewProc("GetMonitorInfoW")
	procGetSystemMetrics     = modUser32.NewProc("GetSystemMetrics")
	procSetWindowPos         = modUser32.NewProc("SetWindowPos")
	procRegNotifyChangeKey   = modAdvapi32.NewProc("RegNotifyChangeKeyValue")
)

func listProcessesPlatform() ([]ProcessInfo, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil, err
	}

	var out []ProcessInfo
	for {
		exeName := windows.UTF16ToString(pe.ExeFile[:])
		fullPath := queryProcessImagePath(pe.ProcessID)
		out = append(out, ProcessInfo{
			PID:       pe.ProcessID,
			ParentPID: pe.ParentProcessID,
			ExeName:   exeName,
			FullPath:  fullPath,
		})
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return out, nil
}

func queryProcessImagePath(pid uint32) string {
	if pid == 0 || pid == 4 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

func isPIDAlivePlatform(pid uint32) bool {
	if pid == 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

func waitProcessExitPlatform(pid uint32, stopCh <-chan struct{}) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return true
	}
	defer windows.CloseHandle(h)

	for {
		ev, err := windows.WaitForSingleObject(h, 200)
		if err == nil && ev == windows.WAIT_OBJECT_0 {
			return true
		}
		select {
		case <-stopCh:
			return false
		default:
		}
	}
}

func suspendProcessPlatform(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	r1, _, _ := procNtSuspendProcess.Call(uintptr(h))
	if r1 != 0 {
		return fmt.Errorf("NtSuspendProcess status=0x%x", r1)
	}
	return nil
}

func terminateProcessPlatform(pid uint32, exitCode uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, exitCode)
}

// --- Windows Job Object (atomic process tree termination + kill-on-close) ---

type winJob struct {
	mu     sync.Mutex
	handle windows.Handle
}

func newKillOnCloseJobPlatform() (JobHandle, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(
		h,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &winJob{handle: h}, nil
}

func (j *winJob) AssignPID(pid uint32) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle == 0 {
		return errors.New("job closed")
	}
	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ph)
	return windows.AssignProcessToJobObject(j.handle, ph)
}

func (j *winJob) Terminate(exitCode uint32) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle == 0 {
		return nil
	}
	return windows.TerminateJobObject(j.handle, exitCode)
}

func (j *winJob) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle == 0 {
		return nil
	}
	err := windows.CloseHandle(j.handle)
	j.handle = 0
	return err
}

// --- Windows Registry WinINet System Proxy ---

func readSystemProxyPlatform() (SystemProxyConfig, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return SystemProxyConfig{}, err
	}
	defer k.Close()

	enableVal, _, _ := k.GetIntegerValue("ProxyEnable")
	serverVal, _, _ := k.GetStringValue("ProxyServer")
	cfg := ParseWinProxyServer(enableVal == 1, serverVal)
	return cfg, nil
}

func watchSystemProxyRegistryPlatform(stopCh <-chan struct{}, onChange func()) {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.NOTIFY|registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer k.Close()

	ev, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		return
	}
	defer windows.CloseHandle(ev)

	const regNotifyChangeLastSet = 0x00000004
	for {
		r1, _, _ := procRegNotifyChangeKey.Call(
			uintptr(k),
			0,
			uintptr(regNotifyChangeLastSet),
			uintptr(ev),
			1,
		)
		if r1 != 0 {
			return
		}
		for {
			waitRes, _ := windows.WaitForSingleObject(ev, 250)
			if waitRes == windows.WAIT_OBJECT_0 {
				if onChange != nil {
					onChange()
				}
				break
			}
			select {
			case <-stopCh:
				return
			default:
			}
		}
	}
}

// --- Windows Named Pipe net.Conn (for Clash Verge Rev / Mihomo Party external-controller-pipe) ---

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type namedPipeConn struct {
	mu       sync.Mutex
	handle   windows.Handle
	path     string
	closed   bool
	deadline time.Time
}

func listNamedPipesPlatform() ([]string, error) {
	pattern, err := windows.UTF16PtrFromString(`\\.\pipe\*`)
	if err != nil {
		return nil, err
	}
	var data windows.Win32finddata
	h, err := windows.FindFirstFile(pattern, &data)
	if err != nil {
		return nil, err
	}
	defer windows.FindClose(h)

	var out []string
	for {
		name := windows.UTF16ToString(data.FileName[:])
		if name != "" && name != "." && name != ".." {
			out = append(out, name)
		}
		if err := windows.FindNextFile(h, &data); err != nil {
			break
		}
	}
	return out, nil
}

func dialNamedPipePlatform(pipePath string, timeout time.Duration) (net.Conn, error) {
	pPtr, err := windows.UTF16PtrFromString(pipePath)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		h, err := windows.CreateFile(
			pPtr,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED,
			0,
		)
		if err == nil {
			return &namedPipeConn{handle: h, path: pipePath}, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func isPipeEOF(err error) bool {
	return errors.Is(err, windows.ERROR_BROKEN_PIPE) ||
		errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) ||
		errors.Is(err, windows.ERROR_HANDLE_EOF)
}

func cancelAndWaitOverlapped(h windows.Handle, ov *windows.Overlapped) {
	_ = windows.CancelIoEx(h, ov)
	var done uint32
	_ = windows.GetOverlappedResult(h, ov, &done, true)
}

func (c *namedPipeConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	h := c.handle
	dl := c.deadline
	closed := c.closed
	c.mu.Unlock()
	if closed || h == 0 {
		return 0, net.ErrClosed
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	var done uint32
	err = windows.ReadFile(h, b, &done, &ov)
	if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		if isPipeEOF(err) {
			return int(done), io.EOF
		}
		return int(done), err
	}
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		waitMs := uint32(windows.INFINITE)
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				cancelAndWaitOverlapped(h, &ov)
				return 0, contextDeadlineErr{}
			}
			waitMs = uint32(rem / time.Millisecond)
			if waitMs == 0 {
				waitMs = 1
			}
		}
		res, werr := windows.WaitForSingleObject(ev, waitMs)
		if werr != nil || res == uint32(windows.WAIT_TIMEOUT) {
			cancelAndWaitOverlapped(h, &ov)
			return 0, contextDeadlineErr{}
		}
		if err := windows.GetOverlappedResult(h, &ov, &done, false); err != nil {
			if isPipeEOF(err) {
				return int(done), io.EOF
			}
			return int(done), err
		}
	}
	if done == 0 && len(b) > 0 {
		return 0, io.EOF
	}
	return int(done), nil
}

func (c *namedPipeConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	h := c.handle
	dl := c.deadline
	closed := c.closed
	c.mu.Unlock()
	if closed || h == 0 {
		return 0, net.ErrClosed
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	var done uint32
	err = windows.WriteFile(h, b, &done, &ov)
	if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		return int(done), err
	}
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		waitMs := uint32(windows.INFINITE)
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				cancelAndWaitOverlapped(h, &ov)
				return 0, contextDeadlineErr{}
			}
			waitMs = uint32(rem / time.Millisecond)
			if waitMs == 0 {
				waitMs = 1
			}
		}
		res, werr := windows.WaitForSingleObject(ev, waitMs)
		if werr != nil || res == uint32(windows.WAIT_TIMEOUT) {
			cancelAndWaitOverlapped(h, &ov)
			return 0, contextDeadlineErr{}
		}
		if err := windows.GetOverlappedResult(h, &ov, &done, false); err != nil {
			return int(done), err
		}
	}
	return int(done), nil
}

func (c *namedPipeConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	h := c.handle
	c.handle = 0
	if h != 0 {
		return windows.CloseHandle(h)
	}
	return nil
}

func (c *namedPipeConn) LocalAddr() net.Addr  { return pipeAddr(c.path) }
func (c *namedPipeConn) RemoteAddr() net.Addr { return pipeAddr(c.path) }
func (c *namedPipeConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}
func (c *namedPipeConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *namedPipeConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

type contextDeadlineErr struct{}

func (contextDeadlineErr) Error() string   { return "named pipe i/o timeout" }
func (contextDeadlineErr) Timeout() bool   { return true }
func (contextDeadlineErr) Temporary() bool { return true }

// --- Windows Defender Firewall Read-Only Inspection (Zero Elevation, Zero Subprocesses) ---

func inspectWindowsFirewallPlatform() (FirewallStatus, error) {
	var st FirewallStatus
	st.ServiceRunning = isWindowsServiceRunning("MpsSvc") && isWindowsServiceRunning("BFE")

	st.DomainEnabled = readFirewallProfileEnabled(`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`)
	st.PrivateEnabled = readFirewallProfileEnabled(`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile`)
	st.PublicEnabled = readFirewallProfileEnabled(`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`)

	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		names, _ := k.ReadValueNames(-1)
		for _, name := range names {
			val, _, err := k.GetStringValue(name)
			if err != nil {
				continue
			}
			lower := strings.ToLower(val)
			if !strings.Contains(lower, "claudeairlock-zerodirect") {
				continue
			}
			if !strings.Contains(lower, "active=true") || !strings.Contains(lower, "action=block") || !strings.Contains(lower, "dir=out") {
				continue
			}
			st.AirlockRules = append(st.AirlockRules, name)
			st.RuleCount++
			if strings.Contains(lower, "0.0.0.0-126.255.255.255") || strings.Contains(lower, "nonloopback") || strings.Contains(lower, "claude.exe") {
				st.HasBlockNonLB = true
			}
			if strings.Contains(lower, "update.exe") || strings.Contains(lower, "squirrel") {
				st.HasBlockUpdate = true
			}
		}
	}
	return st, nil
}

func isWindowsServiceRunning(serviceName string) bool {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)

	svcNamePtr, err := windows.UTF16PtrFromString(serviceName)
	if err != nil {
		return false
	}
	svc, err := windows.OpenService(scm, svcNamePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(svc)

	var status windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svc, &status); err != nil {
		return false
	}
	return status.CurrentState == windows.SERVICE_RUNNING
}

func readFirewallProfileEnabled(subkey string) bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, subkey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetIntegerValue("EnableFirewall")
	return err == nil && val == 1
}

// --- Desktop Helpers (ShellExecute, Dark Mode Titlebar, Folder Picker, Alert) ---

func openTargetPlatform(target string) error {
	verb, _ := windows.UTF16PtrFromString("open")
	file, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	r, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), 0, 0, windows.SW_SHOWNORMAL)
	if r <= 32 {
		return fmt.Errorf("ShellExecuteW failed code=%d", r)
	}
	return nil
}

func runElevatedPowerShellPlatform(scriptPath string, args ...string) error {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString("powershell.exe")
	paramParts := []string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", fmt.Sprintf(`"%s"`, scriptPath)}
	for _, a := range args {
		paramParts = append(paramParts, a)
	}
	params, _ := windows.UTF16PtrFromString(strings.Join(paramParts, " "))
	r, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), uintptr(unsafe.Pointer(params)), 0, windows.SW_SHOWNORMAL)
	if r <= 32 {
		return fmt.Errorf("无法请求管理员权限运行脚本 (code=%d)", r)
	}
	return nil
}

func setWindowDarkModePlatform(hwnd uintptr, dark bool) {
	if hwnd == 0 {
		return
	}
	var val int32
	if dark {
		val = 1
	}
	// DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Win10 2004+ / Win11), fallback 19
	const dwmwaDark20 = 20
	const dwmwaDark19 = 19
	r, _, _ := procDwmSetWindowAttr.Call(hwnd, dwmwaDark20, uintptr(unsafe.Pointer(&val)), unsafe.Sizeof(val))
	if r != 0 {
		procDwmSetWindowAttr.Call(hwnd, dwmwaDark19, uintptr(unsafe.Pointer(&val)), unsafe.Sizeof(val))
	}
}

type winMonitorInfo struct {
	CbSize    uint32
	RcMonitor Rect
	RcWork    Rect
	DwFlags   uint32
}

func querySystemDPI() uint32 {
	if procGetDpiForSystem.Find() == nil {
		if r, _, _ := procGetDpiForSystem.Call(); r >= 96 {
			return uint32(r)
		}
	}
	return 96
}

func queryWindowDPI(hwnd uintptr) uint32 {
	if hwnd != 0 && procGetDpiForWindow.Find() == nil {
		if r, _, _ := procGetDpiForWindow.Call(hwnd); r >= 96 {
			return uint32(r)
		}
	}
	return querySystemDPI()
}

func queryWindowWorkArea(hwnd uintptr) Rect {
	const monitorDefaultToNearest = 2
	if hwnd != 0 && procMonitorFromWindow.Find() == nil && procGetMonitorInfoW.Find() == nil {
		hMon, _, _ := procMonitorFromWindow.Call(hwnd, monitorDefaultToNearest)
		if hMon != 0 {
			var mi winMonitorInfo
			mi.CbSize = uint32(unsafe.Sizeof(mi))
			r, _, _ := procGetMonitorInfoW.Call(hMon, uintptr(unsafe.Pointer(&mi)))
			if r != 0 && mi.RcWork.Right > mi.RcWork.Left && mi.RcWork.Bottom > mi.RcWork.Top {
				return mi.RcWork
			}
		}
	}
	w, _, _ := procGetSystemMetrics.Call(0) // SM_CXSCREEN
	h, _, _ := procGetSystemMetrics.Call(1) // SM_CYSCREEN
	if w > 0 && h > 0 {
		return Rect{Left: 0, Top: 0, Right: int32(w), Bottom: int32(h)}
	}
	return Rect{Left: 0, Top: 0, Right: 1920, Bottom: 1040}
}

func computeChromeInsets(style, exStyle, dpi uint32) (int, int) {
	rc := Rect{Left: 0, Top: 0, Right: 1000, Bottom: 1000}
	ok := false
	if procAdjustWindowRectDpi.Find() == nil {
		if r, _, _ := procAdjustWindowRectDpi.Call(
			uintptr(unsafe.Pointer(&rc)),
			uintptr(style),
			0,
			uintptr(exStyle),
			uintptr(dpi),
		); r != 0 {
			ok = true
		}
	}
	if !ok && procAdjustWindowRectEx.Find() == nil {
		if r, _, _ := procAdjustWindowRectEx.Call(
			uintptr(unsafe.Pointer(&rc)),
			uintptr(style),
			0,
			uintptr(exStyle),
		); r != 0 {
			ok = true
		}
	}
	if !ok {
		scale := float64(dpi) / 96.0
		return int(16 * scale), int(39 * scale)
	}
	return int((rc.Right - rc.Left) - 1000), int((rc.Bottom - rc.Top) - 1000)
}

func initialWindowMetricsPlatform(logicalW, logicalH int) (uint, uint) {
	dpi := querySystemDPI()
	const wsOverlappedWindow = 0x00CF0000
	chromeW, chromeH := computeChromeInsets(wsOverlappedWindow, 0, dpi)
	work := queryWindowWorkArea(0)
	p := ComputeDPIWindowPlacement(dpi, logicalW, logicalH, logicalW, logicalH, chromeW, chromeH, work)
	return uint(p.Width), uint(p.Height)
}

func adjustAndCenterWindowForDPIPlatform(hwnd uintptr, logicalClientW, logicalClientH, minLogicalClientW, minLogicalClientH int) (int, int) {
	if hwnd == 0 {
		return minLogicalClientW, minLogicalClientH
	}
	dpi := queryWindowDPI(hwnd)
	gwlStyleIdx := int32(-16)
	gwlExStyleIdx := int32(-20)
	styleRaw, _, _ := procGetWindowLongW.Call(hwnd, uintptr(gwlStyleIdx))
	exStyleRaw, _, _ := procGetWindowLongW.Call(hwnd, uintptr(gwlExStyleIdx))
	style := uint32(styleRaw)
	if style == 0 {
		style = 0x00CF0000 // WS_OVERLAPPEDWINDOW
	}
	exStyle := uint32(exStyleRaw)

	chromeW, chromeH := computeChromeInsets(style, exStyle, dpi)
	work := queryWindowWorkArea(hwnd)
	p := ComputeDPIWindowPlacement(dpi, logicalClientW, logicalClientH, minLogicalClientW, minLogicalClientH, chromeW, chromeH, work)

	const swpFlags = 0x0004 | 0x0010 | 0x0020 // SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED
	_, _, _ = procSetWindowPos.Call(
		hwnd,
		0,
		uintptr(p.X),
		uintptr(p.Y),
		uintptr(p.Width),
		uintptr(p.Height),
		swpFlags,
	)
	return int(p.MinW), int(p.MinH)
}

func pickFolderDialogPlatform(title, initialDir string) (string, bool) {
	psScript := fmt.Sprintf(`
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog
$dlg.Description = %q
$dlg.UseDescriptionForTitle = $true
if (Test-Path %q) { $dlg.SelectedPath = %q }
if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    Write-Output $dlg.SelectedPath
}
`, title, initialDir, initialDir)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-STA", "-WindowStyle", "Hidden", "-Command", psScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	selected := strings.TrimSpace(string(out))
	if selected == "" {
		return "", false
	}
	return selected, true
}

func sendDesktopAlertPlatform(title, message string) {
	escapedTitle := strings.ReplaceAll(title, "'", "''")
	escapedMsg := strings.ReplaceAll(message, "'", "''")
	psScript := fmt.Sprintf(`
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$n = New-Object System.Windows.Forms.NotifyIcon
$n.Icon = [System.Drawing.SystemIcons]::Shield
$n.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Error
$n.BalloonTipTitle = '%s'
$n.BalloonTipText = '%s'
$n.Visible = $true
$n.ShowBalloonTip(7000)
Start-Sleep -Seconds 7
$n.Dispose()
`, escapedTitle, escapedMsg)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", psScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}

func bringProcessWindowToFrontPlatform(pid uint32) bool {
	found := false
	cb := syscall.NewCallback(func(hwnd uintptr, lparam uintptr) uintptr {
		var winPID uint32
		procGetWindowThreadPID.Call(hwnd, uintptr(unsafe.Pointer(&winPID)))
		if winPID == pid {
			vis, _, _ := procIsWindowVisible.Call(hwnd)
			if vis != 0 {
				procShowWindow.Call(hwnd, windows.SW_RESTORE)
				procSetForegroundWindow.Call(hwnd)
				found = true
				return 0
			}
		}
		return 1
	})
	procEnumWindows.Call(cb, 0)
	return found
}

// Ensure strconv is referenced if needed
var _ = strconv.Itoa
