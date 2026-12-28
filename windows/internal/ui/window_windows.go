//go:build windows

package ui

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/config"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/logger"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/winapi"
	"github.com/QuantumCanvaX/claude-airlock/windows/web"
	"github.com/jchv/go-webview2"
)

// RunGUI launches the native Windows Edge WebView2 window with Aura Bento Liquid Glass UI.
// Falls back cleanly to Edge/Chrome --app= standalone window if WebView2 Runtime is missing.
func RunGUI(previewMode bool) int {
	ctrl := NewAppController(previewMode)
	defer ctrl.CleanupBeforeQuit()

	paths := config.CurrentPaths()
	_ = os.MkdirAll(paths.WebViewDataDir, 0o700)

	initW, initH := winapi.InitialWindowMetrics(960, 700)
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		DataPath:  paths.WebViewDataDir,
		AutoFocus: true,
		WindowOptions: webview2.WindowOptions{
			Title:  "Claude护盾 · AEGIS GATE",
			Width:  initW,
			Height: initH,
			IconId: 1,
			Center: true,
		},
	})
	if w == nil {
		logger.Shared.Warn("WebView2 Runtime 不可用，自动降级为 Edge/Chrome 独立应用窗口模式")
		return runEdgeAppFallback(ctrl)
	}
	defer w.Destroy()

	hwnd := uintptr(w.Window())
	minW, minH := winapi.AdjustAndCenterWindowForDPI(hwnd, 960, 700, 840, 604)
	w.SetSize(minW, minH, webview2.HintMin)

	snap := ctrl.Snapshot()
	winapi.SetWindowDarkMode(hwnd, snap.Config.ThemeMode == config.ThemeDark)

	ctrl.SetPushCallbacks(
		func(next UIStateDTO) {
			data, err := json.Marshal(next)
			if err != nil {
				return
			}
			js := fmt.Sprintf("if(window.__airlockPushState){window.__airlockPushState(%s);}", string(data))
			w.Dispatch(func() {
				w.Eval(js)
			})
		},
		func(dark bool) {
			w.Dispatch(func() {
				winapi.SetWindowDarkMode(hwnd, dark)
			})
		},
	)

	rpcMethods := []string{
		"getState", "setTheme", "setLaunchTarget", "chooseWorkdir",
		"startChecks", "safeLaunch", "safeShutdown", "closeSession",
		"toggleLock", "manualConfirm", "installFirewall",
		"openLog", "openExternal", "refreshProfiles", "probeExitForSetup", "saveConfig",
	}
	for _, m := range rpcMethods {
		methodName := m
		_ = w.Bind("airlock_"+methodName, func(payloadJSON string) (string, error) {
			res, err := ctrl.HandleRPC(methodName, payloadJSON)
			if err != nil {
				return "", err
			}
			b, err := json.Marshal(res)
			if err != nil {
				return "", err
			}
			return string(b), nil
		})
	}

	w.SetHtml(web.BuildStandaloneHTML())
	ctrl.StartupInit()
	w.Run()
	return 0
}

func runEdgeAppFallback(ctrl *AppController) int {
	urlStr, shutdown, err := ctrl.StartLoopbackUIServer()
	if err != nil {
		logger.Shared.Error("启动降级 UI 服务失败：" + err.Error())
		return 1
	}
	defer shutdown()
	ctrl.StartupInit()

	browser := findChromiumBrowser()
	if browser != "" {
		cmd := exec.Command(browser, "--app="+urlStr, "--window-size=960,700")
		if err := cmd.Start(); err == nil {
			_ = cmd.Wait()
			return 0
		}
	}
	_ = winapi.OpenTarget(urlStr)
	select {}
}

func findChromiumBrowser() string {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Google", "Chrome", "Application", "chrome.exe"),
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}
