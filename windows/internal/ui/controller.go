package ui

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/check"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/clash"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/config"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/firewall"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/guard"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/ipmask"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/lock"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/logger"
	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/winapi"
	"github.com/QuantumCanvaX/claude-airlock/windows/web"
)

type UISessionDTO struct {
	ID         string              `json:"id"`
	Target     config.LaunchTarget `json:"target"`
	PID        uint32              `json:"pid"`
	FolderName string              `json:"folderName,omitempty"`
}

type UIStateDTO struct {
	Version           string                    `json:"version"`
	IsPortable        bool                      `json:"isPortable"`
	Config            config.GuardConfig        `json:"config"`
	Items             []check.CheckItem         `json:"items"`
	IsChecking        bool                      `json:"isChecking"`
	CanSafeLaunch     bool                      `json:"canSafeLaunch"`
	LaunchButtonTitle string                    `json:"launchButtonTitle"`
	IsSetupComplete   bool                      `json:"isSetupComplete"`
	IsOriginalLocked  bool                      `json:"isOriginalLocked"`
	ExitIPDisplay     string                    `json:"exitIPDisplay"`
	ExitRegionDisplay string                    `json:"exitRegionDisplay"`
	NodeDisplay       string                    `json:"nodeDisplay"`
	LatencyDisplay    string                    `json:"latencyDisplay"`
	DisplayWorkdir    string                    `json:"displayWorkdir"`
	ActiveSessions    []UISessionDTO            `json:"activeSessions"`
	LastCheckAt       string                    `json:"lastCheckAt,omitempty"`
	LastVerifiedIP    string                    `json:"lastVerifiedIP,omitempty"`
	AlertReason       string                    `json:"alertReason,omitempty"`
	AlertAt           string                    `json:"alertAt,omitempty"`
	LastErrorBanner   string                    `json:"lastErrorBanner,omitempty"`
	AvailableProfiles []config.ClashProfileInfo `json:"availableProfiles"`
}

type AppController struct {
	mu                sync.Mutex
	cfg               config.GuardConfig
	env               clash.Environment
	items             []check.CheckItem
	isChecking        bool
	sessions          []guard.ManagedSession
	lastCheckAt       string
	lastVerifiedIP    string
	alertReason       string
	alertAt           string
	lastErrorBanner   string
	availableProfiles []config.ClashProfileInfo
	isLocked          bool
	previewMode       bool

	pg             *guard.ProcessGuard
	onStatePush    func(UIStateDTO)
	onThemeChanged func(dark bool)

	sseMu      sync.Mutex
	sseClients map[chan []byte]struct{}
}

func NewAppController(previewMode bool) *AppController {
	var cfg config.GuardConfig
	if previewMode {
		cfg = config.DefaultConfig()
	} else {
		cfg = config.Load(config.CurrentPaths())
		// Auto-enable RequireFirewall on first launch if Windows Firewall rules are already deployed
		if !cfg.RequireFirewall {
			if st, err := winapi.InspectWindowsFirewall(); err == nil && st.RuleCount > 0 && st.HasBlockNonLB {
				cfg.RequireFirewall = true
			}
		}
	}
	ctrl := &AppController{
		cfg:         cfg,
		env:         clash.NewEnvironment(),
		items:       check.InitialChecklist(cfg),
		previewMode: previewMode,
		pg:          guard.NewProcessGuard(false, rt.DefaultGatePort),
		sseClients:  make(map[chan []byte]struct{}),
	}
	if !previewMode {
		ctrl.isLocked = lock.IsLocked()
		ctrl.pg.OnSessionsChanged = func(sessions []guard.ManagedSession) {
			ctrl.mu.Lock()
			ctrl.sessions = sessions
			if len(sessions) > 0 && ctrl.lastCheckAt == "" {
				ctrl.lastCheckAt = time.Now().Format("15:04:05")
				ctrl.lastVerifiedIP = ipmask.MaskPublicIPs(ctrl.cfg.ExpectedIP)
			}
			if len(sessions) == 0 {
				ctrl.lastCheckAt = ""
				ctrl.lastVerifiedIP = ""
			}
			ctrl.isLocked = lock.IsLocked()
			ctrl.mu.Unlock()
			ctrl.broadcastState()
		}
		ctrl.pg.OnWatchdogCheckPassed = func(at time.Time, ip string) {
			ctrl.mu.Lock()
			ctrl.lastCheckAt = at.Format("15:04:05")
			ctrl.lastVerifiedIP = ipmask.MaskPublicIPs(ip)
			ctrl.mu.Unlock()
			ctrl.broadcastState()
		}
		ctrl.pg.OnWatchdogAlertKilled = func(reason string) {
			ctrl.mu.Lock()
			ctrl.sessions = nil
			ctrl.alertReason = ipmask.MaskPublicIPs(reason)
			ctrl.alertAt = time.Now().Format("15:04:05")
			ctrl.lastErrorBanner = ipmask.MaskPublicIPs(reason)
			ctrl.isLocked = lock.IsLocked()
			ctrl.mu.Unlock()
			ctrl.broadcastState()
		}
	} else {
		ctrl.seedDemoPreviewData()
	}
	return ctrl
}

// seedDemoPreviewData populates RFC 5737 synthetic preview data (198.51.100.x) for --ui-preview screenshot verification.
func (c *AppController) seedDemoPreviewData() {
	c.cfg.ExpectedIP = "198.51.100.42"
	c.cfg.ExpectedCountry = "JP"
	c.cfg.RequireFirewall = true
	c.cfg.AllowedProfiles = []config.AllowedSubscriptionProfile{
		{ID: "demo-1", Name: "JP-Clean-Sub", UID: "DEMO08xK9pQ2m", Host: "198.51.100.88", URL: "http://198.51.100.88:8080/sub-demo111111"},
		{ID: "demo-2", Name: "JP-Backup-Sub", UID: "DEMO09yL2mR4n", Host: "198.51.100.99", URL: "http://198.51.100.99:8080/sub-demo222222"},
	}
	c.cfg.CLIWorkingDirectory = `C:\Users\demo\workspace\my-project`
	c.availableProfiles = []config.ClashProfileInfo{
		{UID: "DEMO08xK9pQ2m", Name: "JP-Clean-Sub", Host: "198.51.100.88", URL: "http://198.51.100.88:8080/sub-demo111111", IsCurrent: true},
		{UID: "DEMO09yL2mR4n", Name: "JP-Backup-Sub", Host: "198.51.100.99", URL: "http://198.51.100.99:8080/sub-demo222222", IsCurrent: false},
	}
	c.isLocked = true
	c.items = []check.CheckItem{
		{ID: 1, Title: "Clash 代理核心进程运行中", Status: check.StatusPassed, MeasuredValue: "verge-mihomo.exe (PID 14820)", Detail: "Clash Verge Rev 代理核心正在运行"},
		{ID: 2, Title: "Clash 当前订阅匹配允许订阅（2 项）", Status: check.StatusPassed, MeasuredValue: "JP-Clean-Sub (DEMO08xK9pQ2m)", Detail: "当前订阅地址与白名单精确匹配（http://***.***.100.88:8080/sub-***，共允许 2 个订阅）"},
		{ID: 3, Title: "系统代理或 TUN 已开启（二选一即可）", Status: check.StatusPassed, MeasuredValue: "系统代理 :7897 + TUN", Detail: "Windows 系统代理（WinINet）与 TUN 虚拟网卡均正常激活"},
		{ID: 4, Title: "出口 IP 严格等于 ***.***.100.42", Status: check.StatusPassed, MeasuredValue: "***.***.100.42 · JP (NRT)", Detail: "claude.ai、anthropic.com 均匹配目标 IP，api.anthropic.com 经代理可达"},
		{ID: 5, Title: "ip.net.coffee 声誉参考分 ≥ 85", Status: check.StatusPassed, MeasuredValue: "92 分 · JP (***.***.100.0/24)", Detail: "第三方声誉参考分达标（仅供参考，不代表官方风控结果）"},
		{ID: 6, Title: "Clash DNS 出口抽检未见受限地区", Status: check.StatusPassed, MeasuredValue: "ECS:***.***.100.10(JP) · DNS:Cloudflare", Detail: "抽检 Clash DNS (127.0.0.1:53) 未见受限地区归属（注：HTTPS 代理下由远端解析，不代表全系统无直连 DNS）"},
		{ID: 7, Title: "本机无公网 IPv6 地址且核心 IPv6 关闭", Status: check.StatusPassed, MeasuredValue: "无公网 IPv6 · 核心 IPv6 关", Detail: "本机网卡未见公网 IPv6 且核心 IPv6 已关闭（默认跳过公网直连 IPv6 探针，零公网直连发包）"},
		{ID: 8, Title: "Clash 全局模式与固定节点连通正常", Status: check.StatusPassed, MeasuredValue: "JP-Node-01 · 142ms", Detail: "固定落地节点匹配当前订阅（global 模式），出口连通正常"},
		{ID: 9, Title: "Windows 防火墙零直连规则已激活", Status: check.StatusPassed, MeasuredValue: "WFP 在线 · 8 条零直连规则生效", Detail: "Windows Defender 防火墙（MpsSvc/BFE）与 ClaudeAirlock-ZeroDirect 出站拦截规则已激活"},
	}
}

func (c *AppController) SetPushCallbacks(onState func(UIStateDTO), onTheme func(bool)) {
	c.mu.Lock()
	c.onStatePush = onState
	c.onThemeChanged = onTheme
	c.mu.Unlock()
}

func (c *AppController) StartupInit() {
	if c.previewMode {
		return
	}
	go func() {
		if !lock.IsLocked() {
			if err := lock.SetLocked(true); err != nil && err != lock.ErrNotFound {
				c.mu.Lock()
				c.lastErrorBanner = err.Error()
				c.mu.Unlock()
			}
		}
		c.mu.Lock()
		c.isLocked = lock.IsLocked()
		c.mu.Unlock()
		c.StartChecks()
	}()
}

func (c *AppController) CleanupBeforeQuit() {
	if c.previewMode {
		return
	}
	c.pg.SafeShutdown(true)
}

func (c *AppController) Snapshot() UIStateDTO {
	c.mu.Lock()
	defer c.mu.Unlock()

	itemsCopy := make([]check.CheckItem, len(c.items))
	for i, it := range c.items {
		it.Title = ipmask.MaskPublicIPs(it.Title)
		it.MeasuredValue = ipmask.MaskPublicIPs(it.MeasuredValue)
		it.Detail = ipmask.MaskPublicIPs(it.Detail)
		itemsCopy[i] = it
	}

	var exitIP, exitRegion, nodeDisp, latDisp string
	exitIP = "未配置"
	if strings.TrimSpace(c.cfg.ExpectedIP) != "" {
		exitIP = ipmask.MaskPublicIPs(c.cfg.ExpectedIP)
	}
	exitRegion = c.cfg.ExpectedCountry
	if exitRegion == "" {
		exitRegion = "--"
	}
	nodeDisp = "待核验"
	latDisp = "--"

	for _, it := range itemsCopy {
		if it.ID == 4 && it.Status == check.StatusPassed && it.MeasuredValue != "" {
			parts := strings.SplitN(it.MeasuredValue, " · ", 2)
			exitIP = parts[0]
			if len(parts) > 1 {
				exitRegion = parts[1]
			}
		}
		if it.ID == 8 && it.Status == check.StatusPassed && it.MeasuredValue != "" {
			parts := strings.SplitN(it.MeasuredValue, " · ", 2)
			nodeDisp = parts[0]
			if len(parts) > 1 {
				latDisp = parts[1]
			}
		}
	}

	var sessDTOs []UISessionDTO
	desktopRunning := false
	for _, s := range c.sessions {
		if s.Target == config.LaunchTargetDesktop {
			desktopRunning = true
		}
		folder := ""
		if s.Workdir != "" {
			folder = filepath.Base(s.Workdir)
		}
		sessDTOs = append(sessDTOs, UISessionDTO{
			ID:         s.ID,
			Target:     s.Target,
			PID:        s.PID,
			FolderName: folder,
		})
	}
	if sessDTOs == nil {
		sessDTOs = []UISessionDTO{}
	}

	launchTitle := "安全打开"
	if c.cfg.LaunchTarget == config.LaunchTargetDesktop && desktopRunning {
		launchTitle = "切到桌面端"
	} else if c.cfg.LaunchTarget == config.LaunchTargetCLI && len(c.sessions) > 0 {
		launchTitle = "再开一个终端"
	}

	availCopy := make([]config.ClashProfileInfo, len(c.availableProfiles))
	copy(availCopy, c.availableProfiles)

	return UIStateDTO{
		Version:           config.AppVersion,
		IsPortable:        config.CurrentPaths().IsPortable,
		Config:            c.cfg,
		Items:             itemsCopy,
		IsChecking:        c.isChecking,
		CanSafeLaunch:     check.CanSafeLaunch(c.isChecking, c.items),
		LaunchButtonTitle: launchTitle,
		IsSetupComplete:   c.cfg.IsSetupComplete(),
		IsOriginalLocked:  c.isLocked,
		ExitIPDisplay:     exitIP,
		ExitRegionDisplay: exitRegion,
		NodeDisplay:       nodeDisp,
		LatencyDisplay:    latDisp,
		DisplayWorkdir:    abbreviateWorkdir(c.cfg.CLIWorkingDirectory),
		ActiveSessions:    sessDTOs,
		LastCheckAt:       c.lastCheckAt,
		LastVerifiedIP:    c.lastVerifiedIP,
		AlertReason:       c.alertReason,
		AlertAt:           c.alertAt,
		LastErrorBanner:   c.lastErrorBanner,
		AvailableProfiles: availCopy,
	}
}

func abbreviateWorkdir(raw string) string {
	if raw == "" {
		return "~"
	}
	home, _ := os.UserHomeDir()
	if home != "" {
		if strings.EqualFold(raw, home) {
			return "~"
		}
		if strings.HasPrefix(strings.ToLower(raw), strings.ToLower(home+string(os.PathSeparator))) {
			return "~" + raw[len(home):]
		}
	}
	return raw
}

func (c *AppController) broadcastState() {
	snap := c.Snapshot()
	c.mu.Lock()
	cb := c.onStatePush
	c.mu.Unlock()
	if cb != nil {
		cb(snap)
	}
	data, err := json.Marshal(snap)
	if err != nil {
		return
	}
	c.sseMu.Lock()
	for ch := range c.sseClients {
		select {
		case ch <- data:
		default:
		}
	}
	c.sseMu.Unlock()
}

// --- RPC Handlers ---

func (c *AppController) HandleRPC(method string, rawPayload string) (any, error) {
	switch method {
	case "getState":
		return c.Snapshot(), nil

	case "setTheme":
		var p struct {
			Mode config.AppThemeMode `json:"mode"`
		}
		_ = json.Unmarshal([]byte(rawPayload), &p)
		if p.Mode != config.ThemeDark {
			p.Mode = config.ThemeLight
		}
		c.mu.Lock()
		c.cfg.ThemeMode = p.Mode
		if !c.previewMode {
			if err := c.cfg.Save(config.CurrentPaths()); err != nil {
				logger.Shared.Error("保存主题设置失败: " + err.Error())
				c.lastErrorBanner = "保存配置失败：" + err.Error()
			}
		}
		themeCB := c.onThemeChanged
		c.mu.Unlock()
		if themeCB != nil {
			themeCB(p.Mode == config.ThemeDark)
		}
		return c.Snapshot(), nil

	case "setLaunchTarget":
		var p struct {
			Target config.LaunchTarget `json:"target"`
		}
		_ = json.Unmarshal([]byte(rawPayload), &p)
		c.mu.Lock()
		if p.Target == config.LaunchTargetCLI {
			c.cfg.LaunchTarget = config.LaunchTargetCLI
		} else {
			c.cfg.LaunchTarget = config.LaunchTargetDesktop
		}
		if !c.previewMode {
			if err := c.cfg.Save(config.CurrentPaths()); err != nil {
				logger.Shared.Error("保存启动目标失败: " + err.Error())
				c.lastErrorBanner = "保存配置失败：" + err.Error()
			}
		}
		c.mu.Unlock()
		return c.Snapshot(), nil

	case "chooseWorkdir":
		if !c.previewMode {
			c.mu.Lock()
			cur := c.cfg.CLIWorkingDirectory
			c.mu.Unlock()
			if picked, ok := winapi.PickFolderDialog("选择 Claude Code 工作目录", cur); ok {
				c.mu.Lock()
				c.cfg.CLIWorkingDirectory = picked
				if err := c.cfg.Save(config.CurrentPaths()); err != nil {
					logger.Shared.Error("保存工作目录失败: " + err.Error())
					c.lastErrorBanner = "保存配置失败：" + err.Error()
				}
				c.mu.Unlock()
			}
		}
		return c.Snapshot(), nil

	case "startChecks":
		c.StartChecks()
		return c.Snapshot(), nil

	case "safeLaunch":
		if !c.previewMode {
			c.mu.Lock()
			can := check.CanSafeLaunch(c.isChecking, c.items)
			cfg := c.cfg
			env := c.env
			c.mu.Unlock()
			if can {
				_ = cfg.Save(config.CurrentPaths())
				_, err := c.pg.Launch(cfg.LaunchTarget, cfg, env)
				c.mu.Lock()
				c.isLocked = lock.IsLocked()
				if err != nil {
					c.lastErrorBanner = err.Error()
				} else {
					c.lastErrorBanner = ""
					c.alertReason = ""
				}
				c.mu.Unlock()
			}
		}
		return c.Snapshot(), nil

	case "safeShutdown":
		if !c.previewMode {
			c.pg.SafeShutdown(false)
			c.mu.Lock()
			c.sessions = nil
			c.lastCheckAt = ""
			c.lastVerifiedIP = ""
			c.isLocked = lock.IsLocked()
			c.mu.Unlock()
		}
		return c.Snapshot(), nil

	case "closeSession":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal([]byte(rawPayload), &p)
		if !c.previewMode && p.ID != "" {
			c.pg.CloseSession(p.ID, false)
		}
		return c.Snapshot(), nil

	case "toggleLock":
		if !c.previewMode {
			targetLock := !lock.IsLocked()
			err := lock.SetLocked(targetLock)
			c.mu.Lock()
			c.isLocked = lock.IsLocked()
			if err != nil {
				c.lastErrorBanner = err.Error()
			} else {
				c.lastErrorBanner = ""
			}
			c.mu.Unlock()
		} else {
			c.mu.Lock()
			c.isLocked = !c.isLocked
			c.mu.Unlock()
		}
		return c.Snapshot(), nil

	case "manualConfirm":
		var p struct {
			ID int `json:"id"`
		}
		_ = json.Unmarshal([]byte(rawPayload), &p)
		c.mu.Lock()
		if check.ApplyManualScoreOverride(c.items, p.ID) {
			logger.Shared.Warn(fmt.Sprintf("检查 #%d 用户在接口暂不可达时确认了单次人工放行", p.ID))
		}
		c.mu.Unlock()
		return c.Snapshot(), nil

	case "installFirewall":
		if !c.previewMode {
			if err := firewall.LaunchSetupElevated("Install"); err != nil {
				c.mu.Lock()
				c.lastErrorBanner = err.Error()
				c.mu.Unlock()
			} else {
				c.mu.Lock()
				c.lastErrorBanner = ""
				c.mu.Unlock()
			}
		}
		return c.Snapshot(), nil

	case "openLog":
		if !c.previewMode {
			logPath := logger.Shared.LogPath()
			if _, err := os.Stat(logPath); err != nil {
				logger.Shared.Info("打开日志文件")
			}
			_ = winapi.OpenTarget(logPath)
		}
		return map[string]bool{"ok": true}, nil

	case "openExternal":
		var p struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal([]byte(rawPayload), &p)
		if !c.previewMode && (strings.HasPrefix(p.URL, "https://") || strings.HasPrefix(p.URL, "http://")) {
			_ = winapi.OpenTarget(p.URL)
		}
		return map[string]bool{"ok": true}, nil

	case "refreshProfiles":
		if !c.previewMode {
			c.mu.Lock()
			pref := c.env.ClientType
			c.mu.Unlock()
			fresh := clash.ReadAvailableProfiles(pref)
			if len(fresh) > 0 {
				c.mu.Lock()
				c.availableProfiles = fresh
				c.mu.Unlock()
			}
		}
		return c.Snapshot(), nil

	case "probeExitForSetup":
		if c.previewMode {
			return map[string]any{
				"ok":      true,
				"ip":      "198.51.100.42",
				"country": "JP",
				"message": "已读取代理出口：***.***.100.42 · JP (NRT) · JP-Node-01，点下方保存即可生效",
			}, nil
		}
		var p struct {
			Draft config.GuardConfig `json:"draft"`
		}
		_ = json.Unmarshal([]byte(rawPayload), &p)
		res, err := check.ProbeCurrentExitForSetup(p.Draft, check.LiveDependencies())
		if err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, nil
		}
		nodeSuffix := ""
		if res.Node != "" {
			nodeSuffix = " · " + res.Node
		}
		return map[string]any{
			"ok":      true,
			"ip":      res.IP,
			"country": res.Country,
			"message": fmt.Sprintf("已读取代理出口：%s · %s (%s)%s，点下方保存即可生效",
				ipmask.MaskPublicIPs(res.IP), res.Country, res.Colo, nodeSuffix),
		}, nil

	case "saveConfig":
		var updated config.GuardConfig
		if err := json.Unmarshal([]byte(rawPayload), &updated); err != nil {
			return nil, err
		}
		updated.NormalizeAndSyncAllowedProfiles()
		c.mu.Lock()
		if updated.CLIWorkingDirectory == "" {
			updated.CLIWorkingDirectory = c.cfg.CLIWorkingDirectory
		}
		if updated.LaunchTarget == "" {
			updated.LaunchTarget = c.cfg.LaunchTarget
		}
		c.cfg = updated
		var saveErr error
		if !c.previewMode {
			saveErr = updated.Save(config.CurrentPaths())
			if saveErr != nil {
				logger.Shared.Error("保存配置失败: " + saveErr.Error())
				c.lastErrorBanner = "保存配置失败：" + saveErr.Error()
			} else {
				c.lastErrorBanner = ""
			}
		}
		themeCB := c.onThemeChanged
		running := len(c.sessions) > 0
		c.mu.Unlock()
		if themeCB != nil {
			themeCB(updated.ThemeMode == config.ThemeDark)
		}
		if !c.previewMode && !running && saveErr == nil {
			c.StartChecks()
		}
		return c.Snapshot(), nil

	default:
		return nil, fmt.Errorf("unknown RPC method: %s", method)
	}
}

func (c *AppController) StartChecks() {
	if c.previewMode {
		return
	}
	c.mu.Lock()
	if c.isChecking || len(c.sessions) > 0 {
		c.mu.Unlock()
		return
	}
	c.isChecking = true
	c.lastErrorBanner = ""
	c.alertReason = ""
	c.isLocked = lock.IsLocked()
	c.items = check.InitialChecklist(c.cfg)
	cfgCopy := c.cfg
	c.mu.Unlock()
	c.broadcastState()

	go func() {
		check.RunAllChecks(
			cfgCopy,
			clash.TestOverrides{},
			check.LiveDependencies(),
			func(detected clash.Environment) {
				c.mu.Lock()
				c.env = detected
				if len(detected.AvailableProfiles) > 0 {
					c.availableProfiles = detected.AvailableProfiles
				}
				c.mu.Unlock()
				c.broadcastState()
			},
			func(updated check.CheckItem) {
				c.mu.Lock()
				for i := range c.items {
					if c.items[i].ID == updated.ID {
						c.items[i] = updated
						break
					}
				}
				c.mu.Unlock()
				c.broadcastState()
			},
		)
		c.mu.Lock()
		c.isChecking = false
		c.mu.Unlock()
		c.broadcastState()
	}()
}

// StartLoopbackUIServer starts a token-authenticated 127.0.0.1:0 HTTP+SSE server (NEVER port 17897)
// for WebView2 fallback (`msedge --app=`) and cross-OS `--ui-preview`.
func (c *AppController) StartLoopbackUIServer() (urlStr string, shutdown func(), err error) {
	var ln net.Listener
	for i := 0; i < 10; i++ {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			return "", nil, e
		}
		if l.Addr().(*net.TCPAddr).Port == int(rt.DefaultGatePort) {
			_ = l.Close()
			continue
		}
		ln = l
		break
	}
	if ln == nil {
		return "", nil, fmt.Errorf("无法绑定临时 UI 端口")
	}

	var tokBytes [16]byte
	_, _ = rand.Read(tokBytes[:])
	token := hex.EncodeToString(tokBytes[:])
	htmlDoc := web.BuildStandaloneHTML()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != token {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(htmlDoc))
	})
	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != token {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		ch := make(chan []byte, 16)
		c.sseMu.Lock()
		c.sseClients[ch] = struct{}{}
		c.sseMu.Unlock()
		defer func() {
			c.sseMu.Lock()
			delete(c.sseClients, ch)
			c.sseMu.Unlock()
		}()

		for {
			select {
			case <-r.Context().Done():
				return
			case payload := <-ch:
				_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
				flusher.Flush()
			}
		}
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Airlock-Token") != token {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		method := strings.TrimPrefix(r.URL.Path, "/api/")
		var bodyBytes []byte
		if r.Body != nil {
			defer r.Body.Close()
			buf := make([]byte, 256*1024)
			n, _ := r.Body.Read(buf)
			bodyBytes = buf[:n]
		}
		res, rpcErr := c.HandleRPC(method, string(bodyBytes))
		if rpcErr != nil {
			http.Error(w, rpcErr.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(res)
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()

	port := ln.Addr().(*net.TCPAddr).Port
	return fmt.Sprintf("http://127.0.0.1:%d/?token=%s", port, token), func() {
		_ = srv.Close()
		_ = ln.Close()
	}, nil
}
