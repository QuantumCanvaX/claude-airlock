package check

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/clash"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/config"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/firewall"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/ipmask"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/logger"
	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/winapi"
)

type CheckStatus string

const (
	StatusPending CheckStatus = "pending"
	StatusRunning CheckStatus = "running"
	StatusPassed  CheckStatus = "passed"
	StatusFailed  CheckStatus = "failed"
)

type CheckItem struct {
	ID                  int         `json:"id"`
	Title               string      `json:"title"`
	Status              CheckStatus `json:"status"`
	MeasuredValue       string      `json:"measuredValue"`
	Detail              string      `json:"detail"`
	ElapsedMs           int         `json:"elapsedMs"`
	ManualURL           string      `json:"manualURL,omitempty"`
	ActionLabel         string      `json:"actionLabel,omitempty"`
	ActionKind          string      `json:"actionKind,omitempty"` // "install-firewall"
	AllowsManualConfirm bool        `json:"allowsManualConfirm"`
}

func InitialChecklist(cfg config.GuardConfig) []CheckItem {
	ipLabel := "（请先在设置中填写）"
	if strings.TrimSpace(cfg.ExpectedIP) != "" {
		ipLabel = ipmask.MaskPublicIPs(cfg.ExpectedIP)
	}
	subCount := len(cfg.EffectiveAllowedProfiles())
	subTitle := "Clash 当前订阅匹配指定订阅"
	if subCount > 1 {
		subTitle = fmt.Sprintf("Clash 当前订阅匹配允许订阅（%d 项）", subCount)
	}
	list := []CheckItem{
		{ID: 1, Title: "Clash 代理核心进程运行中", Status: StatusPending, Detail: "等待检测"},
		{ID: 2, Title: subTitle, Status: StatusPending, Detail: "等待检测"},
		{ID: 3, Title: "系统代理或 TUN 已开启（二选一即可）", Status: StatusPending, Detail: "等待检测"},
		{ID: 4, Title: "出口 IP 严格等于 " + ipLabel, Status: StatusPending, Detail: "等待检测"},
		{ID: 5, Title: fmt.Sprintf("ip.net.coffee 声誉参考分 ≥ %d", int(cfg.MinScore)), Status: StatusPending, Detail: "等待检测"},
		{ID: 6, Title: "Clash DNS 出口抽检未见受限地区", Status: StatusPending, Detail: "等待检测"},
		{ID: 7, Title: "本机无公网 IPv6 地址且核心 IPv6 关闭", Status: StatusPending, Detail: "等待检测"},
		{ID: 8, Title: selectedNodeTitle(cfg.RequireGlobalMode), Status: StatusPending, Detail: "等待检测"},
	}
	if cfg.RequireFirewall {
		list = append(list, CheckItem{
			ID:     9,
			Title:  "Windows 防火墙零直连规则已激活",
			Status: StatusPending,
			Detail: "等待检测",
		})
	}
	return list
}

func selectedNodeTitle(requireGlobal bool) string {
	if requireGlobal {
		return "Clash 全局模式与固定节点连通正常"
	}
	return "Clash 实际路由节点连通正常"
}

func CanSafeLaunch(isChecking bool, items []CheckItem) bool {
	if isChecking || len(items) == 0 {
		return false
	}
	for _, it := range items {
		if it.Status != StatusPassed {
			return false
		}
	}
	return true
}

func ApplyManualScoreOverride(items []CheckItem, itemID int) bool {
	for i := range items {
		if items[i].ID == itemID && items[i].AllowsManualConfirm {
			items[i].Status = StatusPassed
			items[i].MeasuredValue = "人工核验放行（仅本次）"
			items[i].Detail = "用户已手动打开 ip.net.coffee 核实并确认本次单次放行（重新检测后自动重置）"
			items[i].AllowsManualConfirm = false
			return true
		}
	}
	return false
}

// --- OutboundAttemptRecorder (per-category & per-host instrumentation for zero-leak tests) ---

type AttemptCategory string

const (
	CatExitIPTrace     AttemptCategory = "exitIPTrace"
	CatExitIPSecondary AttemptCategory = "exitIPSecondary"
	CatAPIReachability AttemptCategory = "apiReachability"
	CatNetCoffeeScore  AttemptCategory = "netCoffeeScore"
	CatDNSQuery        AttemptCategory = "dnsQuery"
	CatGeoLookup       AttemptCategory = "geoLookup"
	CatDirectIPv6      AttemptCategory = "directIPv6"
)

type OutboundAttemptRecorder struct {
	mu           sync.Mutex
	byCatHost    map[string]int
	byCategory   map[AttemptCategory]int
	byHost       map[string]int
}

func NewOutboundAttemptRecorder() *OutboundAttemptRecorder {
	return &OutboundAttemptRecorder{
		byCatHost:  make(map[string]int),
		byCategory: make(map[AttemptCategory]int),
		byHost:     make(map[string]int),
	}
}

func (r *OutboundAttemptRecorder) Record(cat AttemptCategory, host string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.byCatHost[string(cat)+"|"+host]++
	r.byCategory[cat]++
	r.byHost[host]++
	r.mu.Unlock()
}

func (r *OutboundAttemptRecorder) CountCategoryHost(cat AttemptCategory, host string) int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byCatHost[string(cat)+"|"+host]
}

func (r *OutboundAttemptRecorder) CountCategory(cat AttemptCategory) int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byCategory[cat]
}

func (r *OutboundAttemptRecorder) CountHost(host string) int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byHost[host]
}

func (r *OutboundAttemptRecorder) TotalCount() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	total := 0
	for _, n := range r.byCategory {
		total += n
	}
	return total
}

// --- OutboundGateEvaluator ---

func EvaluateBusinessRoute(env clash.Environment, cfg config.GuardConfig) (allowed bool, leafNode string, blockReason string) {
	if !env.CoreRunning {
		return false, "", "Clash 核心未运行"
	}
	if env.UnsafeEndpointReason != "" {
		return false, "", env.UnsafeEndpointReason
	}
	if env.Mode == "" {
		return false, "", "无法读取 Clash 运行模式 (mode == nil)"
	}
	if env.Mode == "direct" {
		return false, "", "当前 Clash 处于直连模式（direct），流量不会走代理节点"
	}
	if cfg.RequireGlobalMode && env.Mode != "global" {
		return false, "", fmt.Sprintf("当前要求全局模式（global），实际为 %s，存在业务域名分流直连风险", env.Mode)
	}
	switch env.BusinessRouteStatus.Kind {
	case clash.RouteVerified:
		leaf := env.BusinessRouteStatus.LeafNode
		if leaf == "" {
			return false, "", "未能从 Clash 控制接口读取当前命中节点 (selectedNode == nil)"
		}
		upper := strings.ToUpper(leaf)
		if upper == "DIRECT" || upper == "REJECT" || clash.NonLeafNodeTypes[env.SelectedNodeType] {
			typ := env.SelectedNodeType
			if typ == "" {
				typ = "非固定节点"
			}
			return false, "", fmt.Sprintf("当前选中项不是具体固定节点：%s (%s)", leaf, typ)
		}
		if len(env.SubscriptionProxyNames) > 0 && !containsStr(env.SubscriptionProxyNames, leaf) {
			return false, "", fmt.Sprintf("选中节点「%s」不在当前订阅的节点列表中", leaf)
		}
		return true, leaf, ""
	default:
		return false, "", env.BusinessRouteStatus.Reason
	}
}

func EvaluateDestinationRoute(host string, env clash.Environment, cfg config.GuardConfig) (allowed bool, leafNode string, blockReason string) {
	if !env.CoreRunning {
		return false, "", "Clash 核心未运行"
	}
	if env.UnsafeEndpointReason != "" {
		return false, "", env.UnsafeEndpointReason
	}
	if env.Mode == "" {
		return false, "", "无法读取 Clash 运行模式 (mode == nil)"
	}
	if env.Mode == "direct" {
		return false, "", "Clash 处于直连模式 (direct)"
	}
	if cfg.RequireGlobalMode && env.Mode != "global" {
		return false, "", fmt.Sprintf("当前要求全局模式（global），实际为 %s", env.Mode)
	}
	st, exists := env.DestinationRoutes[host]
	if !exists {
		return false, "", fmt.Sprintf("目标主机 %s 缺失显式路由记录（fail-closed）", host)
	}
	switch st.Kind {
	case clash.RouteVerified:
		upper := strings.ToUpper(st.LeafNode)
		if st.LeafNode == "" || upper == "DIRECT" || upper == "REJECT" {
			return false, "", fmt.Sprintf("目标主机 %s 命中非固定代理节点：%s", host, st.LeafNode)
		}
		return true, st.LeafNode, ""
	case clash.RouteUnverified:
		return false, "", fmt.Sprintf("%s 路由未验证：%s", host, st.Reason)
	default:
		return false, "", fmt.Sprintf("%s 路由被拒：%s", host, st.Reason)
	}
}

// --- Dependencies (injectable for 100% deterministic isolated self-tests) ---

type Dependencies struct {
	DetectEnvironment     func(overrides clash.TestOverrides) clash.Environment
	IsTCPPortOpen         func(host string, port int, deadline *rt.MonotonicDeadline) bool
	ReadSystemProxy       func() (winapi.SystemProxyConfig, error)
	ListInterfaceAddrs    func() ([]string, bool, error) // globalIPv6s, hasTUNAdapter, err
	FetchViaProxy         func(targetURL string, proxyPort int, timeoutSec int, allowHTTP bool, retries int, token *rt.EpochCancellationToken, gate rt.GateActivityChecker, beforeLock, betweenRetry func()) HTTPProbeResult
	ProbeStatusViaProxy   func(targetURL string, proxyPort int, timeoutSec int) HTTPProbeResult
	QueryDNSTXT           func(host string, port int, proto rt.TransportProto, domain string, timeout time.Duration) ([]string, error)
	ProbeDirectIPv6       func(timeoutSec int) HTTPProbeResult
	IsPIDAlive            func(pid uint32) bool
	FastQueryController   clash.ControllerFetcher
	InspectFirewall       func() (winapi.FirewallStatus, error)
	Recorder              *OutboundAttemptRecorder
	ProbeAllowHTTP        bool
}

func LiveDependencies() Dependencies {
	return Dependencies{
		DetectEnvironment: func(o clash.TestOverrides) clash.Environment {
			return clash.Detect(o, nil)
		},
		IsTCPPortOpen:      clash.IsTCPPortOpen,
		ReadSystemProxy:    winapi.ReadSystemProxy,
		ListInterfaceAddrs: inspectLocalNetworkInterfaces,
		FetchViaProxy: func(targetURL string, proxyPort int, timeoutSec int, allowHTTP bool, retries int, token *rt.EpochCancellationToken, gate rt.GateActivityChecker, beforeLock, betweenRetry func()) HTTPProbeResult {
			return FetchViaLoopbackProxy(targetURL, proxyPort, timeoutSec, allowHTTP, retries, false, token, gate, beforeLock, betweenRetry)
		},
		ProbeStatusViaProxy: func(targetURL string, proxyPort int, timeoutSec int) HTTPProbeResult {
			return FetchViaLoopbackProxy(targetURL, proxyPort, timeoutSec, false, 0, true, nil, nil, nil, nil)
		},
		QueryDNSTXT:         QueryDNSTXT,
		ProbeDirectIPv6:     ProbeDirectIPv6Literal,
		IsPIDAlive:          winapi.IsPIDAlive,
		FastQueryController: clash.FastQueryController,
		InspectFirewall:     winapi.InspectWindowsFirewall,
	}
}

func inspectLocalNetworkInterfaces() ([]string, bool, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, false, err
	}
	var globalIPv6 []string
	hasTUN := false
	for _, iface := range ifaces {
		if (iface.Flags & net.FlagUp) == 0 {
			continue
		}
		lowerName := strings.ToLower(iface.Name)
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				if v4[0] == 198 && v4[1] == 18 {
					hasTUN = true
				}
				if strings.Contains(lowerName, "mihomo") || strings.Contains(lowerName, "meta") || strings.Contains(lowerName, "clash") || strings.Contains(lowerName, "wintun") {
					if v4[0] == 198 && v4[1] == 18 {
						hasTUN = true
					}
				}
				continue
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if addr.Is6() && !ipmask.IsLocalOrPrivateIPv6(addr) {
				globalIPv6 = append(globalIPv6, addr.String())
			}
		}
	}
	return globalIPv6, hasTUN, nil
}

// --- Core 9-Check Execution ---

var RestrictedCountries = map[string]bool{
	"CN": true, "HK": true, "MO": true, "RU": true,
	"BY": true, "KP": true, "IR": true, "CU": true, "SY": true,
}

func RunAllChecks(
	cfg config.GuardConfig,
	overrides clash.TestOverrides,
	deps Dependencies,
	onEnvDetected func(clash.Environment),
	onItemUpdate func(CheckItem),
) (clash.Environment, []CheckItem) {
	effCfg := cfg
	if overrides.OverrideExpectedIP != "" {
		effCfg.ExpectedIP = overrides.OverrideExpectedIP
	}
	items := InitialChecklist(effCfg)
	env := deps.DetectEnvironment(overrides)
	if onEnvDetected != nil {
		onEnvDetected(env)
	}

	logger.Shared.Info(fmt.Sprintf("开始执行 %d 项安全检测 | 客户端=%s 端口=%d 控制器=%s",
		len(items), env.ClientType, env.ProxyPort, env.Controller.DisplayDescription()))

	update := func(idx int, fn func(*CheckItem)) {
		fn(&items[idx])
		if onItemUpdate != nil {
			onItemUpdate(items[idx])
		}
	}

	// 1. Clash core
	update(0, func(it *CheckItem) { it.Status = StatusRunning; it.Detail = "正在检测代理核心进程..." })
	r1 := check1ClashCore(env)
	update(0, func(it *CheckItem) { *it = r1 })
	logResult(r1)

	// 2. Subscription allowlist
	update(1, func(it *CheckItem) { it.Status = StatusRunning; it.Detail = "正在核对当前订阅配置..." })
	r2 := check2Subscription(env, effCfg)
	update(1, func(it *CheckItem) { *it = r2 })
	logResult(r2)

	// 3. System proxy or TUN
	update(2, func(it *CheckItem) { it.Status = StatusRunning; it.Detail = "正在检查 Windows 系统代理与 TUN 状态..." })
	r3 := check3SystemProxyOrTUN(env, deps)
	update(2, func(it *CheckItem) { *it = r3 })
	logResult(r3)

	// 4. Exit IP (strictly proxied & per-host gated)
	update(3, func(it *CheckItem) { it.Status = StatusRunning; it.Detail = "正在经本地代理校验出口 IP..." })
	r4, observedIP, traceLatencyMs := check4ExitIP(env, effCfg, overrides, deps)
	update(3, func(it *CheckItem) { *it = r4 })
	logResult(r4)

	// 5. ip.net.coffee score >= minScore (per-host gated BEFORE 24h cache fallback)
	update(4, func(it *CheckItem) { it.Status = StatusRunning; it.Detail = "正在查询 ip.net.coffee 参考分..." })
	r5 := check5NetCoffeeScore(env, effCfg, observedIP, r4.Status == StatusPassed, overrides, deps)
	update(4, func(it *CheckItem) { *it = r5 })
	logResult(r5)

	// 6. Clash DNS leak check (pure-Go RFC 1035 TXT + per-host gated geo lookup)
	update(5, func(it *CheckItem) { it.Status = StatusRunning; it.Detail = "正在检测 DNS 出口与泄漏..." })
	r6 := check6DNSLeak(env, effCfg, overrides, deps)
	update(5, func(it *CheckItem) { *it = r6 })
	logResult(r6)

	// 7. IPv6 leak check (local interfaces + strict coreIPv6 == false)
	update(6, func(it *CheckItem) { it.Status = StatusRunning; it.Detail = "正在检测本机网卡 IPv6 与核心配置..." })
	r7 := check7IPv6Leak(env, effCfg, overrides, deps)
	update(6, func(it *CheckItem) { *it = r7 })
	logResult(r7)

	// 8. Selected node & latency
	update(7, func(it *CheckItem) { it.Status = StatusRunning; it.Detail = "正在核对当前代理节点与延迟..." })
	r8 := check8SelectedNode(env, effCfg, observedIP, traceLatencyMs)
	update(7, func(it *CheckItem) { *it = r8 })
	logResult(r8)

	// 9. Windows Defender Firewall Zero-Direct rules (optional, enabled via RequireFirewall)
	if effCfg.RequireFirewall && len(items) > 8 {
		update(8, func(it *CheckItem) { it.Status = StatusRunning; it.Detail = "正在核验 Windows 防火墙零直连规则..." })
		r9 := check9WindowsFirewall(env, overrides)
		update(8, func(it *CheckItem) { *it = r9 })
		logResult(r9)
	}

	passed := 0
	for _, it := range items {
		if it.Status == StatusPassed {
			passed++
		}
	}
	logger.Shared.Info(fmt.Sprintf("全部检测结束：通过 %d/%d", passed, len(items)))
	return env, items
}

// RunFastLocalWatchdog executes a zero-external-traffic watchdog check sharing unified criteria with #8.
func RunFastLocalWatchdog(
	cfg config.GuardConfig,
	expectedNode string,
	overrides clash.TestOverrides,
	deps Dependencies,
) (bool, string) {
	env := deps.DetectEnvironment(overrides)
	if !env.CoreRunning {
		return false, "Clash 核心进程已停止运行"
	}
	if !deps.IsTCPPortOpen("127.0.0.1", env.ProxyPort, rt.NewMonotonicDeadline(800)) {
		return false, fmt.Sprintf("本地代理端口 127.0.0.1:%d 已关闭或不可达", env.ProxyPort)
	}
	proxyInfo, _ := deps.ReadSystemProxy()
	sysProxyOK := isWinSystemProxyOK(proxyInfo, env.ProxyPort)
	_, hasTUN, _ := deps.ListInterfaceAddrs()
	tunUp := env.TUNEnabled || hasTUN
	if !sysProxyOK && !tunUp {
		return false, "检测到 Windows 系统代理与虚拟网卡（TUN）均已关闭，为防流量直连偷跑已立即终止 Claude"
	}

	subOK, hasRule, _ := EvaluateSubscription(env, cfg)
	if hasRule && !subOK {
		curLabel := env.CurrentProfileName
		if curLabel == "" {
			curLabel = env.CurrentProfileUID
		}
		if curLabel == "" {
			curLabel = "未知"
		}
		return false, "检测到 Clash 订阅已切换或不匹配：" + curLabel
	}

	ok, leaf, reason := EvaluateBusinessRoute(env, cfg)
	if !ok {
		return false, reason
	}
	if expectedNode != "" && leaf != expectedNode {
		return false, fmt.Sprintf("检测到 Clash 节点已从「%s」切换为「%s」", expectedNode, leaf)
	}

	if cfg.RequireFirewall {
		fwOK, _, fwDetail := firewall.IsHealthy(env.FirewallStatus)
		if !fwOK {
			return false, "检测到 Windows 防火墙零直连防线异常：" + fwDetail
		}
	}
	return true, ""
}

// RunWatchdogProbe executes the 15-second same-path exit IP verification THROUGH the active local gate proxy.
func RunWatchdogProbe(
	cfg config.GuardConfig,
	expectedNode string,
	probeProxyPort int,
	overrides clash.TestOverrides,
	token *rt.EpochCancellationToken,
	gate rt.GateActivityChecker,
	deps Dependencies,
	beforeLockBarrier func(),
	betweenRetryBarrier func(),
	skipLocalFastCheck bool,
) (bool, string, string) {
	if token != nil && token.IsRevoked() {
		return false, "", "探针代次已撤销"
	}
	activePort := probeProxyPort
	if activePort <= 0 {
		activePort = 7897
	}
	if !skipLocalFastCheck {
		ok, reason := RunFastLocalWatchdog(cfg, expectedNode, overrides, deps)
		if !ok {
			return false, "", reason
		}
		if probeProxyPort <= 0 {
			activePort = deps.DetectEnvironment(overrides).ProxyPort
		}
	}
	if token != nil && token.IsRevoked() {
		return false, "", "探针代次已撤销"
	}
	if overrides.OverrideExitIP != "" {
		if overrides.OverrideExitIP != cfg.ExpectedIP {
			return false, overrides.OverrideExitIP, fmt.Sprintf("出口 IP 异常变更：实测 %s，要求 %s", overrides.OverrideExitIP, cfg.ExpectedIP)
		}
		return true, overrides.OverrideExitIP, ""
	}

	scheme := "https"
	if deps.ProbeAllowHTTP {
		scheme = "http"
	}
	traceRes := deps.FetchViaProxy(
		scheme+"://claude.ai/cdn-cgi/trace",
		activePort, 8, deps.ProbeAllowHTTP, 2,
		token, gate, beforeLockBarrier, betweenRetryBarrier,
	)
	if (token != nil && token.IsRevoked()) || traceRes.ExitCode == -4 {
		return false, "", "探针代次已撤销"
	}
	parsed, ok := ParseCloudflareTrace(traceRes.Body)
	if traceRes.ExitCode != 0 || !ok {
		return false, "", fmt.Sprintf("经代理端口 :%d 探测 claude.ai 失败（错误码 %d）", activePort, traceRes.ExitCode)
	}
	if parsed.IP != cfg.ExpectedIP {
		return false, parsed.IP, fmt.Sprintf("Claude 出口 IP 变更：实测 %s，要求 %s", parsed.IP, cfg.ExpectedIP)
	}
	if cfg.ExpectedCountry != "" && !strings.EqualFold(parsed.Country, cfg.ExpectedCountry) {
		return false, parsed.IP, fmt.Sprintf("Claude 出口地区异常：实测 %s，要求 %s", parsed.Country, cfg.ExpectedCountry)
	}

	if token != nil && token.IsRevoked() {
		return false, "", "探针代次已撤销"
	}

	anthRes := deps.FetchViaProxy(
		scheme+"://anthropic.com/cdn-cgi/trace",
		activePort, 8, deps.ProbeAllowHTTP, 1,
		token, gate, nil, nil,
	)
	if (token != nil && token.IsRevoked()) || anthRes.ExitCode == -4 {
		return false, "", "探针代次已撤销"
	}
	if anthRes.ExitCode == 0 {
		if anthParsed, ok := ParseCloudflareTrace(anthRes.Body); ok && anthParsed.IP != cfg.ExpectedIP {
			return false, anthParsed.IP, fmt.Sprintf("anthropic.com 出口 IP 不一致：实测 %s，要求 %s", anthParsed.IP, cfg.ExpectedIP)
		}
	}
	return true, parsed.IP, ""
}

// --- Individual 9 Checks ---

func check1ClashCore(env clash.Environment) CheckItem {
	start := time.Now()
	item := CheckItem{ID: 1, Title: "Clash 代理核心进程运行中"}
	if env.CoreRunning && env.CorePID > 0 {
		item.Status = StatusPassed
		item.MeasuredValue = fmt.Sprintf("%s (PID %d)", env.CoreProcessName, env.CorePID)
		item.Detail = fmt.Sprintf("%s 代理核心正在运行", env.ClientType)
	} else if env.GUIRunning {
		item.Status = StatusFailed
		item.MeasuredValue = "仅界面进程，核心未运行"
		item.Detail = "检测到客户端界面，但代理核心进程（verge-mihomo.exe / mihomo.exe）未启动"
	} else {
		clientName := string(env.ClientType)
		if env.ClientType == clash.ClientUnknown {
			clientName = "Clash 客户端（Clash Verge Rev / Mihomo Party）"
		}
		item.Status = StatusFailed
		item.MeasuredValue = "未运行"
		item.Detail = "未检测到 Clash 代理核心进程，请先启动 " + clientName
	}
	item.ElapsedMs = int(time.Since(start).Milliseconds())
	return item
}

func EvaluateSubscription(env clash.Environment, cfg config.GuardConfig) (ok bool, hasRule bool, detail string) {
	rules := cfg.EffectiveAllowedProfiles()
	if len(rules) == 0 {
		return false, false, "尚未在设置中配置订阅地址、服务器或 UID（禁止默认放行）"
	}
	if len(rules) == 1 {
		rOK, _, _, singleDetail := evaluateSingleSubscriptionRule(env, rules[0])
		return rOK, true, singleDetail
	}
	for _, rule := range rules {
		rOK, matchKind, display, _ := evaluateSingleSubscriptionRule(env, rule)
		if rOK {
			switch matchKind {
			case "url":
				return true, true, fmt.Sprintf("当前订阅地址与白名单精确匹配（%s，共允许 %d 个订阅）", display, len(rules))
			case "host":
				return true, true, fmt.Sprintf("当前订阅匹配白名单服务器（%s，共允许 %d 个订阅）", display, len(rules))
			default:
				return true, true, fmt.Sprintf("当前订阅匹配白名单「%s」（共允许 %d 个订阅）", display, len(rules))
			}
		}
	}
	curURL := config.NormalizeSubscriptionURL(env.CurrentProfileURL)
	limit := 4
	if len(rules) < limit {
		limit = len(rules)
	}
	previews := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		previews = append(previews, maskedRuleSummary(rules[i]))
	}
	suffix := ""
	if len(rules) > 4 {
		suffix = fmt.Sprintf(" 等 %d 个", len(rules))
	}
	if curURL != "" {
		return false, true, fmt.Sprintf("当前订阅地址（%s）与白名单中的 %d 个订阅均不匹配（允许：%s%s）",
			config.MaskSubscriptionURL(curURL), len(rules), strings.Join(previews, "、"), suffix)
	}
	return false, true, fmt.Sprintf("当前订阅与白名单中的 %d 个订阅均不匹配（允许：%s%s）",
		len(rules), strings.Join(previews, "、"), suffix)
}

func evaluateSingleSubscriptionRule(env clash.Environment, rule config.AllowedSubscriptionProfile) (bool, string, string, string) {
	curUID := env.CurrentProfileUID
	curName := env.CurrentProfileName
	curHost := strings.ToLower(env.CurrentProfileHost)
	curURL := config.NormalizeSubscriptionURL(env.CurrentProfileURL)

	expectedURL := config.NormalizeSubscriptionURL(rule.URL)
	expectedHost := strings.ToLower(strings.TrimSpace(rule.Host))
	expectedUID := strings.TrimSpace(rule.UID)
	expectedName := strings.TrimSpace(rule.Name)

	if expectedURL != "" {
		maskedExpected := config.MaskSubscriptionURL(expectedURL)
		if curURL != "" && curURL == expectedURL {
			return true, "url", maskedExpected, fmt.Sprintf("当前订阅地址与配置精确匹配（%s）", maskedExpected)
		}
		if curURL == "" {
			return false, "url", maskedExpected, fmt.Sprintf("未能读取当前订阅的远程 URL，无法核验指定订阅地址（%s）", maskedExpected)
		}
		return false, "url", maskedExpected, fmt.Sprintf("当前订阅地址（%s）与配置不匹配（期望 %s）", config.MaskSubscriptionURL(curURL), maskedExpected)
	}

	hostMatches := expectedHost != "" && curHost != "" && (curHost == expectedHost || strings.Contains(curHost, expectedHost))
	uidMatches := expectedUID != "" && curUID == expectedUID
	nameMatches := expectedName != "" && curName == expectedName
	uidOrNameOK := uidMatches
	if expectedUID == "" {
		uidOrNameOK = nameMatches
	}
	if hostMatches || uidOrNameOK {
		if hostMatches {
			maskedHost := ipmask.MaskPublicIPs(strings.TrimSpace(rule.Host))
			return true, "host", maskedHost, fmt.Sprintf("当前订阅地址匹配指定服务器（%s）", maskedHost)
		}
		label := expectedName
		if label == "" {
			label = expectedUID
		}
		return true, "meta", label, "当前订阅与白名单一致"
	}
	if expectedHost != "" {
		maskedHost := ipmask.MaskPublicIPs(strings.TrimSpace(rule.Host))
		return false, "host", maskedHost, fmt.Sprintf("当前订阅地址未包含指定服务器「%s」，且 UID 不匹配（%s）", maskedHost, expectedUID)
	}
	label := expectedName
	if label == "" {
		label = expectedUID
	}
	return false, "meta", label, fmt.Sprintf("当前订阅不匹配，期望「%s」(%s)", label, expectedUID)
}

func maskedRuleSummary(rule config.AllowedSubscriptionProfile) string {
	name := strings.TrimSpace(rule.Name)
	if u := config.NormalizeSubscriptionURL(rule.URL); u != "" {
		masked := config.MaskSubscriptionURL(u)
		if name != "" {
			return fmt.Sprintf("%s(%s)", name, masked)
		}
		return masked
	}
	if h := strings.TrimSpace(rule.Host); h != "" {
		masked := ipmask.MaskPublicIPs(h)
		if name != "" {
			return fmt.Sprintf("%s(%s)", name, masked)
		}
		return masked
	}
	uid := strings.TrimSpace(rule.UID)
	if name != "" && uid != "" {
		return fmt.Sprintf("%s(%s)", name, uid)
	}
	if name != "" {
		return name
	}
	return uid
}

func check2Subscription(env clash.Environment, cfg config.GuardConfig) CheckItem {
	start := time.Now()
	subCount := len(cfg.EffectiveAllowedProfiles())
	title := "Clash 当前订阅匹配指定订阅"
	if subCount > 1 {
		title = fmt.Sprintf("Clash 当前订阅匹配允许订阅（%d 项）", subCount)
	}
	item := CheckItem{ID: 2, Title: title}

	if env.CurrentProfileUID == "" && env.CurrentProfileName == "" {
		item.Status = StatusFailed
		item.MeasuredValue = "无法读取"
		safeDir := logger.Sanitize(env.ConfigDir)
		if safeDir == "" {
			safeDir = "Clash 配置目录"
		}
		item.Detail = "未能从 " + safeDir + " 读取到当前选中的订阅配置"
	} else {
		if env.CurrentProfileName == "" {
			item.MeasuredValue = "UID: " + env.CurrentProfileUID
		} else {
			item.MeasuredValue = fmt.Sprintf("%s (%s)", env.CurrentProfileName, env.CurrentProfileUID)
		}
		ok, _, detail := EvaluateSubscription(env, cfg)
		if ok {
			item.Status = StatusPassed
		} else {
			item.Status = StatusFailed
		}
		item.Detail = detail
	}
	item.ElapsedMs = int(time.Since(start).Milliseconds())
	return item
}

func isWinSystemProxyOK(proxy winapi.SystemProxyConfig, expectedPort int) bool {
	return proxy.Enabled &&
		proxy.HTTPHost == "127.0.0.1" && proxy.HTTPSHost == "127.0.0.1" &&
		proxy.HTTPPort == expectedPort && proxy.HTTPSPort == expectedPort
}

func check3SystemProxyOrTUN(env clash.Environment, deps Dependencies) CheckItem {
	start := time.Now()
	item := CheckItem{ID: 3, Title: "系统代理或 TUN 已开启（二选一即可）"}
	if !env.CoreRunning {
		item.Status = StatusFailed
		item.MeasuredValue = "核心未运行"
		item.Detail = "Clash 核心未运行，无法建立代理通道"
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	portOpen := deps.IsTCPPortOpen("127.0.0.1", env.ProxyPort, rt.NewMonotonicDeadline(1000))
	proxyInfo, _ := deps.ReadSystemProxy()
	sysProxyOK := isWinSystemProxyOK(proxyInfo, env.ProxyPort)
	_, hasTUN, _ := deps.ListInterfaceAddrs()
	tunUp := env.TUNEnabled || hasTUN

	if !portOpen {
		item.Status = StatusFailed
		item.MeasuredValue = fmt.Sprintf("端口 :%d 不可达", env.ProxyPort)
		item.Detail = fmt.Sprintf("本地代理端口 127.0.0.1:%d 未监听", env.ProxyPort)
	} else if sysProxyOK && tunUp {
		item.Status = StatusPassed
		item.MeasuredValue = fmt.Sprintf("系统代理 :%d + TUN", env.ProxyPort)
		item.Detail = "Windows 系统代理（WinINet）与 TUN 虚拟网卡均正常激活"
	} else if sysProxyOK {
		item.Status = StatusPassed
		item.MeasuredValue = fmt.Sprintf("系统代理 127.0.0.1:%d", env.ProxyPort)
		item.Detail = "Windows 系统 HTTP/HTTPS 代理指向 Clash，启动 Claude 时将追加独占门禁代理环境变量"
	} else if tunUp {
		item.Status = StatusPassed
		item.MeasuredValue = fmt.Sprintf("TUN 模式 + 端口 :%d", env.ProxyPort)
		item.Detail = "Wintun 虚拟网卡已接管流量，且本地代理端口可用"
	} else {
		item.Status = StatusFailed
		actual := "关"
		if proxyInfo.Enabled {
			actual = proxyInfo.RawServer
		}
		item.MeasuredValue = fmt.Sprintf("系统代理:%s / TUN:关", actual)
		item.Detail = "系统代理与虚拟网卡（TUN）均未开启，请在 Clash 中至少开启其中一项（推荐开启「系统代理」）"
	}
	item.ElapsedMs = int(time.Since(start).Milliseconds())
	return item
}

func check4ExitIP(env clash.Environment, cfg config.GuardConfig, overrides clash.TestOverrides, deps Dependencies) (CheckItem, string, int) {
	start := time.Now()
	ipTitle := "（未配置）"
	if strings.TrimSpace(cfg.ExpectedIP) != "" {
		ipTitle = ipmask.MaskPublicIPs(cfg.ExpectedIP)
	}
	item := CheckItem{ID: 4, Title: "出口 IP 严格等于 " + ipTitle}

	if strings.TrimSpace(cfg.ExpectedIP) == "" || !ipmask.IsValidIPv4(cfg.ExpectedIP) {
		item.Status = StatusFailed
		item.MeasuredValue = "未配置目标 IP"
		item.Detail = "请先点击右上角「设置」填写你的期望 Claude 出口 IPv4（或点击「读取当前代理出口」）"
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item, "", 0
	}

	if ok, _, reason := EvaluateBusinessRoute(env, cfg); !ok {
		item.Status = StatusFailed
		item.MeasuredValue = "路由未授权"
		item.Detail = "已阻止出口探测（零发包）：" + reason
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item, "", 0
	}

	if overrides.OverrideExitIP != "" {
		item.MeasuredValue = overrides.OverrideExitIP
		if overrides.OverrideExitIP == cfg.ExpectedIP {
			item.Status = StatusPassed
			item.Detail = "实测出口 IP 与期望一致（测试覆盖模式）"
		} else {
			item.Status = StatusFailed
			item.Detail = fmt.Sprintf("实测出口 IP 为 %s，要求严格等于 %s", overrides.OverrideExitIP, cfg.ExpectedIP)
		}
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item, overrides.OverrideExitIP, item.ElapsedMs
	}

	claudeOK, _, claudeReason := EvaluateDestinationRoute("claude.ai", env, cfg)
	anthOK, _, _ := EvaluateDestinationRoute("anthropic.com", env, cfg)
	ipinfoOK, _, _ := EvaluateDestinationRoute("ipinfo.io", env, cfg)
	apiOK, _, apiReason := EvaluateDestinationRoute("api.anthropic.com", env, cfg)

	if !claudeOK {
		item.Status = StatusFailed
		item.MeasuredValue = "claude.ai 未授权"
		item.Detail = "已阻止 claude.ai 探测（零发包）：" + claudeReason
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item, "", 0
	}
	if !apiOK {
		item.Status = StatusFailed
		item.MeasuredValue = "api.anthropic.com 未授权"
		item.Detail = "已阻止 api.anthropic.com 探测（零发包）：" + apiReason
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item, "", 0
	}

	var traceRes, anthRes, ipinfoRes HTTPProbeResult
	var apiReachable bool
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		deps.Recorder.Record(CatExitIPTrace, "claude.ai")
		traceRes = deps.FetchViaProxy("https://claude.ai/cdn-cgi/trace", env.ProxyPort, 10, false, 3, nil, nil, nil, nil)
	}()

	if anthOK {
		wg.Add(1)
		go func() {
			defer wg.Done()
			deps.Recorder.Record(CatExitIPTrace, "anthropic.com")
			anthRes = deps.FetchViaProxy("https://anthropic.com/cdn-cgi/trace", env.ProxyPort, 10, false, 2, nil, nil, nil, nil)
		}()
	}

	if ipinfoOK {
		wg.Add(1)
		go func() {
			defer wg.Done()
			deps.Recorder.Record(CatExitIPSecondary, "ipinfo.io")
			ipinfoRes = deps.FetchViaProxy("https://ipinfo.io/ip", env.ProxyPort, 10, false, 2, nil, nil, nil, nil)
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		deps.Recorder.Record(CatAPIReachability, "api.anthropic.com")
		apiCheck := deps.ProbeStatusViaProxy("https://api.anthropic.com/v1/messages", env.ProxyPort, 8)
		code, _ := strconv.Atoi(strings.TrimSpace(apiCheck.Body))
		if code == 0 {
			code = apiCheck.StatusCode
		}
		apiReachable = apiCheck.ExitCode == 0 && code >= 200 && code < 500
	}()

	wg.Wait()

	trace, ok := ParseCloudflareTrace(traceRes.Body)
	if traceRes.ExitCode != 0 || !ok {
		item.Status = StatusFailed
		item.MeasuredValue = "请求失败"
		item.Detail = fmt.Sprintf("经代理请求 claude.ai/cdn-cgi/trace 失败（错误码 %d）", traceRes.ExitCode)
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item, "", 0
	}

	secondarySource := "交叉源"
	secondaryIP := ""
	if anthRes.ExitCode == 0 {
		if at, ok := ParseCloudflareTrace(anthRes.Body); ok {
			secondarySource = "anthropic.com"
			secondaryIP = at.IP
		}
	}
	if secondaryIP == "" && ipinfoRes.ExitCode == 0 {
		if candidate := strings.TrimSpace(ipinfoRes.Body); ipmask.IsValidIPv4(candidate) {
			secondarySource = "ipinfo.io"
			secondaryIP = candidate
		}
	}

	if trace.IP != cfg.ExpectedIP {
		item.Status = StatusFailed
		item.MeasuredValue = fmt.Sprintf("%s (%s)", trace.IP, trace.Country)
		item.Detail = fmt.Sprintf("claude.ai 实测出口 IP 为 %s，不符合要求的 %s", trace.IP, cfg.ExpectedIP)
	} else if cfg.ExpectedCountry != "" && !strings.EqualFold(trace.Country, cfg.ExpectedCountry) {
		item.Status = StatusFailed
		item.MeasuredValue = fmt.Sprintf("%s (%s)", trace.IP, trace.Country)
		item.Detail = fmt.Sprintf("出口地区为 %s，不符合要求的 %s", trace.Country, cfg.ExpectedCountry)
	} else if secondaryIP != "" && secondaryIP != cfg.ExpectedIP {
		item.Status = StatusFailed
		item.MeasuredValue = fmt.Sprintf("claude:%s / %s:%s", trace.IP, secondarySource, secondaryIP)
		item.Detail = fmt.Sprintf("多源出口 IP 不一致：%s 返回 %s，要求 %s", secondarySource, secondaryIP, cfg.ExpectedIP)
	} else if secondaryIP == "" {
		item.Status = StatusFailed
		item.MeasuredValue = fmt.Sprintf("claude:%s / 交叉校验失败", trace.IP)
		item.Detail = "anthropic.com 与 ipinfo.io 交叉校验均失败或路由未授权，按 fail-closed 拦截"
	} else if !apiReachable {
		item.Status = StatusFailed
		item.MeasuredValue = "api.anthropic.com 不可达"
		item.Detail = "经代理连通 api.anthropic.com 失败，请检查代理线路"
	} else {
		item.Status = StatusPassed
		item.MeasuredValue = fmt.Sprintf("%s · %s (%s)", trace.IP, trace.Country, trace.Colo)
		item.Detail = fmt.Sprintf("claude.ai、%s 均匹配目标 IP，api.anthropic.com 经代理可达", secondarySource)
	}

	item.ElapsedMs = int(time.Since(start).Milliseconds())
	return item, trace.IP, traceRes.ElapsedMs
}

// --- 24h Local Score Cache ---

type CachedScore struct {
	ExpectedIP  string  `json:"expectedIP"`
	TrustScore  float64 `json:"trustScore"`
	CIDR        string  `json:"cidr"`
	CountryCode string  `json:"countryCode"`
	VerifiedAt  int64   `json:"verifiedAt"`
}

func SaveScoreCache(ip string, score float64, cidr, country string) {
	payload := CachedScore{
		ExpectedIP:  ip,
		TrustScore:  score,
		CIDR:        cidr,
		CountryCode: strings.ToUpper(country),
		VerifiedAt:  time.Now().Unix(),
	}
	if data, err := json.Marshal(payload); err == nil {
		_ = config.WriteAtomicPrivate(config.CurrentPaths().ScoreCachePath(), data)
	}
}

func LoadValidScoreCache(ip string, minScore float64, expectedCountry string) *CachedScore {
	data, err := os.ReadFile(config.CurrentPaths().ScoreCachePath())
	if err != nil {
		return nil
	}
	var c CachedScore
	if json.Unmarshal(data, &c) != nil {
		return nil
	}
	age := time.Now().Unix() - c.VerifiedAt
	if c.ExpectedIP != ip || age < 0 || age > 24*3600 {
		return nil
	}
	if !ipmask.IPv4InCIDR(ip, c.CIDR) || c.TrustScore < minScore {
		return nil
	}
	cc := strings.ToUpper(c.CountryCode)
	if RestrictedCountries[cc] {
		return nil
	}
	if expectedCountry != "" && cc != strings.ToUpper(expectedCountry) {
		return nil
	}
	return &c
}

func check5NetCoffeeScore(
	env clash.Environment,
	cfg config.GuardConfig,
	observedIP string,
	exitIPPassed bool,
	overrides clash.TestOverrides,
	deps Dependencies,
) CheckItem {
	start := time.Now()
	item := CheckItem{
		ID:        5,
		Title:     fmt.Sprintf("ip.net.coffee 声誉参考分 ≥ %d", int(cfg.MinScore)),
		ManualURL: "https://ip.net.coffee/claude/",
	}

	// Route gates STRICTLY BEFORE loadValidScoreCache!
	if ok, _, reason := EvaluateBusinessRoute(env, cfg); !ok {
		item.Status = StatusFailed
		item.MeasuredValue = "路由未授权"
		item.Detail = "已阻止 ip.net.coffee 查询（零发包、禁用缓存回退）：" + reason
		item.AllowsManualConfirm = false
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}
	if ok, _, reason := EvaluateDestinationRoute("ip.net.coffee", env, cfg); !ok {
		item.Status = StatusFailed
		item.MeasuredValue = "路由未授权"
		item.Detail = "ip.net.coffee 路由未通过门控（零发包、禁止人工覆盖）：" + reason
		item.AllowsManualConfirm = false
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	if overrides.ForceScoreUnavailable {
		item.Status = StatusFailed
		item.MeasuredValue = "接口暂不可达"
		item.Detail = "无法自动获取 ip.net.coffee 分数（不默认放行；可点击手动查看并在确认无误后单次放行）"
		item.AllowsManualConfirm = exitIPPassed
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}
	if overrides.OverrideScore != nil {
		sc := *overrides.OverrideScore
		item.MeasuredValue = fmt.Sprintf("%d 分", int(sc))
		if sc >= cfg.MinScore {
			item.Status = StatusPassed
			item.Detail = "第三方参考分达标（测试覆盖模式）"
		} else {
			item.Status = StatusFailed
			item.Detail = fmt.Sprintf("实测参考分 %d 低于最低要求 %d（评分不达标禁止放行）", int(sc), int(cfg.MinScore))
		}
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	targetIP := observedIP
	if targetIP == "" {
		targetIP = cfg.ExpectedIP
	}
	if !ipmask.IsValidIPv4(targetIP) {
		item.Status = StatusFailed
		item.MeasuredValue = "无有效出口 IP"
		item.Detail = "未获取到合法出口 IP，无法查询参考分"
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	apiURL := "https://ip.net.coffee/api/iprisk/" + targetIP
	deps.Recorder.Record(CatNetCoffeeScore, "ip.net.coffee")
	res := deps.FetchViaProxy(apiURL, env.ProxyPort, 10, false, 3, nil, nil, nil, nil)
	var parsed map[string]any
	if res.ExitCode != 0 || json.Unmarshal([]byte(res.Body), &parsed) != nil {
		if exitIPPassed {
			if cached := LoadValidScoreCache(targetIP, cfg.MinScore, cfg.ExpectedCountry); cached != nil {
				item.Status = StatusPassed
				item.MeasuredValue = fmt.Sprintf("%d 分 · 24h缓存", int(cached.TrustScore))
				item.Detail = fmt.Sprintf("ip.net.coffee 接口暂不可达（错误码 %d），已使用 24 小时内同 IP 缓存结果（%s）", res.ExitCode, cached.CIDR)
				item.ElapsedMs = int(time.Since(start).Milliseconds())
				return item
			}
		}
		item.Status = StatusFailed
		item.MeasuredValue = "接口暂不可达"
		item.Detail = fmt.Sprintf("请求 ip.net.coffee 失败（错误码 %d）且无有效缓存；可手动查看后确认单次放行", res.ExitCode)
		item.AllowsManualConfirm = exitIPPassed
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	score, okScore := parsed["trust_score"].(float64)
	cidr, okCIDR := parsed["cidr"].(string)
	countryRaw, okCC := parsed["countryCode"].(string)
	if !okScore || math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 100 || !okCIDR || !okCC {
		item.Status = StatusFailed
		item.MeasuredValue = "解析异常"
		item.Detail = "ip.net.coffee 返回字段变化或解析失败；可手动查看后确认单次放行"
		item.AllowsManualConfirm = exitIPPassed
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	if !ipmask.IPv4InCIDR(targetIP, cidr) {
		item.Status = StatusFailed
		item.MeasuredValue = fmt.Sprintf("CIDR 不匹配 (%s)", cidr)
		item.Detail = fmt.Sprintf("返回的评分段 %s 未包含实际出口 IP %s", cidr, targetIP)
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	country := strings.ToUpper(countryRaw)
	if RestrictedCountries[country] || (cfg.ExpectedCountry != "" && country != strings.ToUpper(cfg.ExpectedCountry)) {
		item.Status = StatusFailed
		item.MeasuredValue = fmt.Sprintf("%d 分 · %s", int(score), country)
		item.Detail = fmt.Sprintf("评分地区为 %s，不符合要求（%s）或属于受限地区（不可放行）", country, cfg.ExpectedCountry)
	} else if score < cfg.MinScore {
		item.Status = StatusFailed
		item.MeasuredValue = fmt.Sprintf("%d 分 (%s)", int(score), cidr)
		item.Detail = fmt.Sprintf("参考分 %d 低于最低要求 %d（评分过低，禁止放行）", int(score), int(cfg.MinScore))
	} else {
		SaveScoreCache(targetIP, score, cidr, country)
		item.Status = StatusPassed
		item.MeasuredValue = fmt.Sprintf("%d 分 · %s (%s)", int(score), country, cidr)
		item.Detail = "第三方声誉参考分达标（仅供参考，不代表官方风控结果）"
	}
	item.ElapsedMs = int(time.Since(start).Milliseconds())
	return item
}

func check6DNSLeak(env clash.Environment, cfg config.GuardConfig, overrides clash.TestOverrides, deps Dependencies) CheckItem {
	start := time.Now()
	item := CheckItem{ID: 6, Title: "Clash DNS 出口抽检未见受限地区"}

	if ok, _, reason := EvaluateBusinessRoute(env, cfg); !ok {
		item.Status = StatusFailed
		item.MeasuredValue = "路由未授权"
		item.Detail = "已阻止 DNS 抽检（零发包）：" + reason
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}
	if overrides.ForceDNSLeakIP != "" {
		item.Status = StatusFailed
		item.MeasuredValue = "泄漏: " + overrides.ForceDNSLeakIP
		item.Detail = fmt.Sprintf("检测到 DNS 出口归属受限地区（%s）", overrides.ForceDNSLeakIP)
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}
	if !env.DNSEnabled {
		item.Status = StatusFailed
		item.MeasuredValue = "Clash DNS 未启用"
		item.Detail = "Clash 配置中 dns.enable 未开启，请载入 scripts\\clash-dns-override.js 全局扩展脚本"
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	dnsHost := env.DNSListenHost
	dnsPort := env.DNSListenPort
	dnsTag := fmt.Sprintf("%s:%d", dnsHost, dnsPort)

	deps.Recorder.Record(CatDNSQuery, dnsTag)
	akamaiRecords, _ := deps.QueryDNSTXT(dnsHost, dnsPort, rt.ProtoUDP, "whoami.ds.akahelp.net", 4*time.Second)
	deps.Recorder.Record(CatDNSQuery, dnsTag)
	googleRecords, _ := deps.QueryDNSTXT(dnsHost, dnsPort, rt.ProtoUDP, "o-o.myaddr.l.google.com", 4*time.Second)

	var resolverIPs []string
	ecsIP := ""
	for _, rec := range akamaiRecords {
		cleaned := strings.ReplaceAll(rec, `"`, "")
		parts := strings.Fields(cleaned)
		if len(parts) >= 2 {
			if parts[0] == "ns" || parts[0] == "ip" {
				resolverIPs = append(resolverIPs, parts[1])
			} else if parts[0] == "ecs" {
				ecsIP = strings.SplitN(parts[1], "/", 2)[0]
			}
		}
	}
	for _, rec := range googleRecords {
		cleaned := strings.TrimSpace(strings.ReplaceAll(rec, `"`, ""))
		if cleaned != "" && !strings.HasPrefix(cleaned, ";") && !strings.Contains(cleaned, " ") {
			resolverIPs = append(resolverIPs, cleaned)
		}
	}

	if len(resolverIPs) == 0 && ecsIP == "" {
		item.Status = StatusFailed
		item.MeasuredValue = "未验证"
		item.Detail = fmt.Sprintf("Clash DNS (%s) 探测无响应，无法确认 DNS 出口（fail-closed；Windows 若 53 端口被占用可改用 127.0.0.1:1053）", dnsTag)
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	type checkTarget struct {
		label string
		ip    string
	}
	var targets []checkTarget
	if ecsIP != "" {
		targets = append(targets, checkTarget{label: "ECS", ip: ecsIP})
	}
	uniq := uniqueSorted(resolverIPs)
	for i := 0; i < len(uniq) && i < 2; i++ {
		targets = append(targets, checkTarget{label: "DNS", ip: uniq[i]})
	}

	var summaryTags []string
	for _, t := range targets {
		if known := knownOverseasResolverLabel(t.ip); known != "" {
			summaryTags = append(summaryTags, fmt.Sprintf("%s:%s", t.label, known))
			continue
		}
		cc, isp := lookupCountryViaProxy(t.ip, env, cfg, deps)
		if cc != "" {
			if RestrictedCountries[cc] {
				if isp == "" {
					isp = cc
				}
				item.Status = StatusFailed
				item.MeasuredValue = fmt.Sprintf("%s %s (%s)", t.label, t.ip, cc)
				item.Detail = fmt.Sprintf("检测到 DNS 出口归属受限地区 %s：%s（%s）", cc, t.ip, isp)
				item.ElapsedMs = int(time.Since(start).Milliseconds())
				return item
			}
			summaryTags = append(summaryTags, fmt.Sprintf("%s:%s(%s)", t.label, t.ip, cc))
		} else {
			item.Status = StatusFailed
			item.MeasuredValue = fmt.Sprintf("%s (归属未知)", t.ip)
			item.Detail = fmt.Sprintf("无法确认 DNS 解析器 %s 的国家归属，按 fail-closed 拦截", t.ip)
			item.ElapsedMs = int(time.Since(start).Milliseconds())
			return item
		}
	}

	item.Status = StatusPassed
	item.MeasuredValue = strings.Join(summaryTags, " · ")
	item.Detail = fmt.Sprintf("抽检 Clash DNS (%s) 未见受限地区归属（注：HTTPS 代理下由远端解析，不代表全系统无直连 DNS）", dnsTag)
	item.ElapsedMs = int(time.Since(start).Milliseconds())
	return item
}

func check7IPv6Leak(env clash.Environment, cfg config.GuardConfig, overrides clash.TestOverrides, deps Dependencies) CheckItem {
	start := time.Now()
	item := CheckItem{ID: 7, Title: "本机无公网 IPv6 地址且核心 IPv6 关闭"}

	if overrides.ForceIPv6Unverified {
		item.Status = StatusFailed
		item.MeasuredValue = "未验证"
		item.Detail = "无法确认 IPv6 状态（按要求未验证即不通过）"
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	globalIPv6s, _, err := deps.ListInterfaceAddrs()
	if err != nil {
		item.Status = StatusFailed
		item.MeasuredValue = "未验证"
		item.Detail = "读取本机网卡信息失败，无法验证 IPv6 状态（未验证按不通过处理）"
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}
	if len(globalIPv6s) > 0 {
		item.Status = StatusFailed
		item.MeasuredValue = fmt.Sprintf("存在公网 IPv6 (%s)", globalIPv6s[0])
		item.Detail = fmt.Sprintf("本机网卡分配了公网 IPv6 地址（%s），请以管理员 PowerShell 运行 Disable-NetAdapterBinding -Name '*' -ComponentID ms_tcpip6", globalIPv6s[0])
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	if env.CoreIPv6 == nil {
		item.Status = StatusFailed
		item.MeasuredValue = "核心 IPv6 未知"
		item.Detail = "无法读取 Clash 核心 IPv6 配置（coreIPv6 == nil），禁止将未知视为关闭（fail-closed）"
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}
	if *env.CoreIPv6 {
		item.Status = StatusFailed
		item.MeasuredValue = "Clash 核心 IPv6 开启"
		item.Detail = "建议关闭 Clash 核心 IPv6（当前 ipv6: true），避免代理侧 IPv6 泄漏"
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	if !cfg.EnableDirectIPv6Probe || rt.Shared.Policy() != rt.PolicyLive {
		item.Status = StatusPassed
		item.MeasuredValue = "无公网 IPv6 · 核心 IPv6 关"
		item.Detail = "本机网卡未见公网 IPv6 且核心 IPv6 已关闭（默认跳过公网直连 IPv6 探针，零公网直连发包）"
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	deps.Recorder.Record(CatDirectIPv6, "2606:4700:4700::1111")
	probe := deps.ProbeDirectIPv6(4)
	leaked := ""
	if probe.ExitCode == 0 {
		for _, line := range strings.Split(probe.Body, "\n") {
			if strings.HasPrefix(line, "ip=") {
				val := strings.TrimSpace(strings.TrimPrefix(line, "ip="))
				if strings.Contains(val, ":") {
					leaked = val
				}
			}
		}
	}
	if leaked != "" {
		item.Status = StatusFailed
		item.MeasuredValue = "泄漏: " + leaked
		item.Detail = fmt.Sprintf("检测到本机存在可直连公网的 IPv6 出口（%s），可能暴露真实位置", leaked)
	} else if probe.ExitCode != 0 {
		item.Status = StatusPassed
		item.MeasuredValue = "无公网 IPv6 · 核心关 · 探针不可达"
		item.Detail = "本机网卡未见公网 IPv6、核心 IPv6 已关闭且主动直连探针不可达"
	} else {
		item.Status = StatusFailed
		item.MeasuredValue = "未验证"
		item.Detail = "IPv6 探测返回非预期响应，按不通过处理"
	}
	item.ElapsedMs = int(time.Since(start).Milliseconds())
	return item
}

func check8SelectedNode(env clash.Environment, cfg config.GuardConfig, observedIP string, traceLatencyMs int) CheckItem {
	start := time.Now()
	item := CheckItem{ID: 8, Title: selectedNodeTitle(cfg.RequireGlobalMode)}

	ok, node, reason := EvaluateBusinessRoute(env, cfg)
	if !ok {
		item.Status = StatusFailed
		if env.Mode != "" {
			mv := "模式:" + env.Mode
			if env.SelectedNode != "" {
				mv += " · " + env.SelectedNode
			}
			item.MeasuredValue = mv
		} else {
			item.MeasuredValue = "路由未验证"
		}
		item.Detail = reason
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	if observedIP != cfg.ExpectedIP {
		obs := observedIP
		if obs == "" {
			obs = "不可达"
		}
		item.Status = StatusFailed
		item.MeasuredValue = fmt.Sprintf("%s → %s", node, obs)
		item.Detail = "当前节点实测出口不是 " + cfg.ExpectedIP
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}

	dialerTag := ""
	if env.SelectedNodeDialerProxy != "" {
		dialerTag = fmt.Sprintf(" (链式:%s)", env.SelectedNodeDialerProxy)
	}
	routePrefix := ""
	if env.Mode == "rule" {
		routePrefix = fmt.Sprintf("[%s] ", env.EffectiveRouteGroup)
	}
	latency := traceLatencyMs
	if latency <= 0 {
		latency = int(time.Since(start).Milliseconds())
	}
	if latency > cfg.MaxLatencyMs {
		item.Status = StatusFailed
		item.MeasuredValue = fmt.Sprintf("%s%s · %dms", node, dialerTag, latency)
		item.Detail = fmt.Sprintf("代理连通延迟过高（%dms > 阈值 %dms）", latency, cfg.MaxLatencyMs)
	} else {
		modeStr := env.Mode
		if modeStr == "" {
			modeStr = "global"
		}
		item.Status = StatusPassed
		item.MeasuredValue = fmt.Sprintf("%s%s%s · %dms", routePrefix, node, dialerTag, latency)
		item.Detail = fmt.Sprintf("固定落地节点匹配当前订阅（%s 模式），出口连通正常", modeStr)
	}
	item.ElapsedMs = int(time.Since(start).Milliseconds())
	return item
}

func check9WindowsFirewall(env clash.Environment, overrides clash.TestOverrides) CheckItem {
	start := time.Now()
	item := CheckItem{
		ID:          9,
		Title:       "Windows 防火墙零直连规则已激活",
		ActionLabel: "一键部署防火墙规则",
		ActionKind:  "install-firewall",
	}
	if overrides.ForceFirewallStopped {
		item.Status = StatusFailed
		item.MeasuredValue = "未启用"
		item.Detail = "Windows 防火墙服务或零直连出站规则未激活，请点击一键部署或运行 scripts\\setup-windows-firewall.ps1"
		item.ElapsedMs = int(time.Since(start).Milliseconds())
		return item
	}
	ok, mv, detail := firewall.IsHealthy(env.FirewallStatus)
	item.MeasuredValue = mv
	item.Detail = detail
	if ok {
		item.Status = StatusPassed
		item.ActionLabel = ""
		item.ActionKind = ""
	} else {
		item.Status = StatusFailed
	}
	item.ElapsedMs = int(time.Since(start).Milliseconds())
	return item
}

// --- Onboarding One-Click Exit IP Probe (Fail-Closed & Route-Gated) ---

type SetupExitProbeResult struct {
	IP      string `json:"ip"`
	Country string `json:"country"`
	Colo    string `json:"colo"`
	Node    string `json:"node"`
}

func ProbeCurrentExitForSetup(cfg config.GuardConfig, deps Dependencies) (SetupExitProbeResult, error) {
	if rt.Shared.Policy() == rt.PolicyLocalMetadataOnly {
		return SetupExitProbeResult{}, fmt.Errorf("当前处于只读元数据策略，已禁止网络探测")
	}
	env := deps.DetectEnvironment(clash.TestOverrides{})
	if ok, _, reason := EvaluateBusinessRoute(env, cfg); !ok {
		return SetupExitProbeResult{}, fmt.Errorf("已阻止读取（零发包）：%s", reason)
	}
	if ok, _, reason := EvaluateDestinationRoute("claude.ai", env, cfg); !ok {
		return SetupExitProbeResult{}, fmt.Errorf("已阻止读取（零发包）：%s", reason)
	}
	if !deps.IsTCPPortOpen("127.0.0.1", env.ProxyPort, rt.NewMonotonicDeadline(1000)) {
		return SetupExitProbeResult{}, fmt.Errorf("本地代理端口 127.0.0.1:%d 未监听，请确认 Clash 代理已启动", env.ProxyPort)
	}

	deps.Recorder.Record(CatExitIPTrace, "claude.ai")
	claudeRes := deps.FetchViaProxy("https://claude.ai/cdn-cgi/trace", env.ProxyPort, 10, false, 2, nil, nil, nil, nil)
	trace, ok := ParseCloudflareTrace(claudeRes.Body)
	if claudeRes.ExitCode != 0 || !ok {
		if anthOK, _, _ := EvaluateDestinationRoute("anthropic.com", env, cfg); anthOK {
			deps.Recorder.Record(CatExitIPTrace, "anthropic.com")
			anthRes := deps.FetchViaProxy("https://anthropic.com/cdn-cgi/trace", env.ProxyPort, 10, false, 2, nil, nil, nil, nil)
			if anthRes.ExitCode == 0 {
				trace, ok = ParseCloudflareTrace(anthRes.Body)
			}
		}
	}
	if !ok {
		return SetupExitProbeResult{}, fmt.Errorf("经代理读取出口 IP 失败，请确认当前 Clash 落地节点可正常访问 claude.ai")
	}
	if RestrictedCountries[strings.ToUpper(trace.Country)] {
		return SetupExitProbeResult{}, fmt.Errorf("当前代理出口位于受限地区 %s（%s），请先切换至非受限落地节点后再读取",
			trace.Country, ipmask.MaskPublicIPs(trace.IP))
	}
	return SetupExitProbeResult{
		IP:      trace.IP,
		Country: trace.Country,
		Colo:    trace.Colo,
		Node:    env.SelectedNode,
	}, nil
}

// --- Helpers ---

type CloudflareTrace struct {
	IP      string
	Country string
	Colo    string
}

func ParseCloudflareTrace(text string) (CloudflareTrace, bool) {
	fields := make(map[string]string)
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			fields[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	ip := fields["ip"]
	loc := strings.ToUpper(fields["loc"])
	if !ipmask.IsValidIPv4(ip) || loc == "" {
		return CloudflareTrace{}, false
	}
	colo := fields["colo"]
	if colo == "" {
		colo = "?"
	}
	return CloudflareTrace{IP: ip, Country: loc, Colo: colo}, true
}

func knownOverseasResolverLabel(ip string) string {
	lower := strings.ToLower(ip)
	if strings.HasPrefix(lower, "2400:cb00:") || strings.HasPrefix(lower, "2606:4700:") ||
		lower == "1.1.1.1" || lower == "1.0.0.1" ||
		ipmask.IPv4InCIDR(ip, "104.16.0.0/12") ||
		ipmask.IPv4InCIDR(ip, "172.64.0.0/13") ||
		ipmask.IPv4InCIDR(ip, "162.158.0.0/15") ||
		ipmask.IPv4InCIDR(ip, "108.162.192.0/18") {
		return "Cloudflare"
	}
	if strings.HasPrefix(lower, "2001:4860:") || lower == "8.8.8.8" || lower == "8.8.4.4" ||
		ipmask.IPv4InCIDR(ip, "74.125.0.0/16") ||
		ipmask.IPv4InCIDR(ip, "172.217.0.0/16") ||
		ipmask.IPv4InCIDR(ip, "172.253.0.0/16") {
		return "Google DNS"
	}
	return ""
}

var (
	geoCacheMu sync.Mutex
	geoCache   = make(map[string]struct{ country, isp string })
)

func lookupCountryViaProxy(ip string, env clash.Environment, cfg config.GuardConfig, deps Dependencies) (string, string) {
	useCache := rt.Shared.Policy() == rt.PolicyLive
	if useCache {
		geoCacheMu.Lock()
		if c, ok := geoCache[ip]; ok {
			geoCacheMu.Unlock()
			return c.country, c.isp
		}
		geoCacheMu.Unlock()
	}
	store := func(cc, isp string) (string, string) {
		cc = strings.ToUpper(cc)
		if useCache {
			geoCacheMu.Lock()
			geoCache[ip] = struct{ country, isp string }{cc, isp}
			geoCacheMu.Unlock()
		}
		return cc, isp
	}

	// Per-host fallback gating: ip-api.com -> ipinfo.io -> ipwho.is
	if ok, _, _ := EvaluateDestinationRoute("ip-api.com", env, cfg); ok {
		deps.Recorder.Record(CatGeoLookup, "ip-api.com")
		res := deps.FetchViaProxy(fmt.Sprintf("http://ip-api.com/json/%s?fields=status,countryCode,isp", ip), env.ProxyPort, 8, true, 2, nil, nil, nil, nil)
		if res.ExitCode == 0 {
			var m map[string]any
			if json.Unmarshal([]byte(res.Body), &m) == nil && m["status"] == "success" {
				if cc, ok := m["countryCode"].(string); ok && len(cc) == 2 {
					isp, _ := m["isp"].(string)
					return store(cc, isp)
				}
			}
		}
	}

	if ok, _, _ := EvaluateDestinationRoute("ipinfo.io", env, cfg); ok {
		deps.Recorder.Record(CatGeoLookup, "ipinfo.io")
		res := deps.FetchViaProxy(fmt.Sprintf("https://ipinfo.io/%s/country", ip), env.ProxyPort, 8, false, 2, nil, nil, nil, nil)
		if res.ExitCode == 0 {
			cc := strings.ToUpper(strings.TrimSpace(res.Body))
			if len(cc) == 2 {
				return store(cc, "")
			}
		}
	}

	if ok, _, _ := EvaluateDestinationRoute("ipwho.is", env, cfg); ok {
		deps.Recorder.Record(CatGeoLookup, "ipwho.is")
		res := deps.FetchViaProxy(fmt.Sprintf("https://ipwho.is/%s", ip), env.ProxyPort, 8, false, 1, nil, nil, nil, nil)
		if res.ExitCode == 0 {
			var m map[string]any
			if json.Unmarshal([]byte(res.Body), &m) == nil {
				if cc, ok := m["country_code"].(string); ok && len(cc) == 2 {
					return store(cc, "")
				}
			}
		}
	}
	return "", ""
}

func logResult(item CheckItem) {
	icon := "FAIL"
	if item.Status == StatusPassed {
		icon = "PASS"
	}
	logger.Shared.Info(fmt.Sprintf("检查 #%d [%s] %s | 实测=%s | 说明=%s", item.ID, icon, item.Title, item.MeasuredValue, item.Detail))
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func uniqueSorted(in []string) []string {
	m := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		if _, ok := m[s]; !ok {
			m[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
