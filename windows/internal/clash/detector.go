package clash

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/config"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/logger"
	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/winapi"
)

const MaxControllerResponseBytes = 4 * 1024 * 1024

type ControllerFetcher func(ep rt.ControllerEndpoint, path string, deadline *rt.MonotonicDeadline) ([]byte, error)

func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

func IsTCPPortOpen(host string, port int, deadline *rt.MonotonicDeadline) bool {
	policy := rt.Shared.Policy()
	if policy == rt.PolicyLocalMetadataOnly {
		return false
	}
	if policy == rt.PolicyStrictLoopbackAllowlist {
		okMock := rt.Shared.ValidateConnect(host, port, rt.ProtoTCP, rt.TargetMockTestServer) == nil
		okGate := rt.Shared.ValidateConnect(host, port, rt.ProtoTCP, rt.TargetGateListener) == nil
		okCtrl := rt.Shared.ValidateConnect(host, port, rt.ProtoTCP, rt.TargetController) == nil
		if !okMock && !okGate && !okCtrl {
			return false
		}
	}
	if port <= 0 || port > 65535 {
		return false
	}
	rem := 800 * time.Millisecond
	if deadline != nil {
		if deadline.IsExpired() {
			return false
		}
		rem = deadline.Remaining()
	}
	targetHost := host
	if strings.EqualFold(targetHost, "localhost") {
		targetHost = "127.0.0.1"
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", targetHost, port), rem)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// FastQueryController queries Mihomo external controller over Windows Named Pipe, Unix socket, or Loopback TCP
// honoring a strict MonotonicDeadline and 4MB cap. Never sends secrets to non-loopback hosts.
func FastQueryController(ep rt.ControllerEndpoint, path string, deadline *rt.MonotonicDeadline) ([]byte, error) {
	if ep.Kind == rt.ControllerNone {
		return nil, fmt.Errorf("未配置外部控制器")
	}
	if ep.Kind == rt.ControllerTCP && ep.Secret != "" && !IsLoopbackHost(ep.Host) {
		logger.Shared.Warn(fmt.Sprintf("拒绝向非本机回环控制器 (%s:%d) 发送认证 secret", ep.Host, ep.Port))
		return nil, fmt.Errorf("非回环控制器禁止发送 secret")
	}
	if err := rt.Shared.ValidateControllerConnect(ep); err != nil {
		return nil, err
	}
	if deadline == nil {
		deadline = rt.NewMonotonicDeadline(800)
	}
	if deadline.IsExpired() {
		return nil, fmt.Errorf("控制器请求预算已超时")
	}

	var dialFn func(ctx context.Context, network, addr string) (net.Conn, error)
	var hostHeader string
	switch ep.Kind {
	case rt.ControllerNamedPipe:
		pipePath := ep.Path
		hostHeader = "localhost"
		dialFn = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return winapi.DialNamedPipe(pipePath, deadline.Remaining())
		}
	case rt.ControllerUnixSocket:
		sockPath := ep.Path
		hostHeader = "localhost"
		dialFn = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return net.DialTimeout("unix", sockPath, deadline.Remaining())
		}
	case rt.ControllerTCP:
		targetHost := ep.Host
		if strings.EqualFold(targetHost, "localhost") {
			targetHost = "127.0.0.1"
		}
		targetAddr := fmt.Sprintf("%s:%d", targetHost, ep.Port)
		hostHeader = fmt.Sprintf("%s:%d", ep.Host, ep.Port)
		dialFn = func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: deadline.Remaining()}
			return d.DialContext(ctx, "tcp", targetAddr)
		}
	default:
		return nil, fmt.Errorf("不支持的控制器类型")
	}

	transport := &http.Transport{
		DialContext:       dialFn,
		Proxy:             nil, // NEVER use system proxy for local controller!
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	ctx, cancel := context.WithDeadline(context.Background(), deadline.Time())
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+hostHeader+path, nil)
	if err != nil {
		return nil, err
	}
	req.Host = hostHeader
	if ep.Kind == rt.ControllerTCP && ep.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+ep.Secret)
	}

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("controller HTTP %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, MaxControllerResponseBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(body) > MaxControllerResponseBytes {
		return nil, fmt.Errorf("controller response exceeded 4MB cap")
	}
	return body, nil
}

// Detect discovers the active Windows Clash Verge Rev / Mihomo Party / Clash Nyanpasu environment (read-only).
func Detect(overrides TestOverrides, deadline *rt.MonotonicDeadline) Environment {
	env := NewEnvironment()

	appData := os.Getenv("APPDATA")
	localAppData := os.Getenv("LOCALAPPDATA")
	vergeDir := filepath.Join(appData, "io.github.clash-verge-rev.clash-verge-rev")
	partyDir := filepath.Join(appData, "mihomo-party")
	nyanpasuDir := filepath.Join(appData, "clash-nyanpasu")
	if _, err := os.Stat(vergeDir); err != nil && localAppData != "" {
		alt := filepath.Join(localAppData, "io.github.clash-verge-rev.clash-verge-rev")
		if _, err2 := os.Stat(alt); err2 == nil {
			vergeDir = alt
		}
	}

	// 1. Enumerate Windows processes (zero subprocesses via CreateToolhelp32Snapshot)
	var runningVerge, runningParty, runningNyanpasu bool
	if procs, err := winapi.ListProcesses(); err == nil && !overrides.ForceClashStopped {
		for _, p := range procs {
			name := strings.ToLower(p.ExeName)
			full := strings.ToLower(p.FullPath)

			if strings.Contains(name, "verge-mihomo") || strings.Contains(name, "clash-verge") || strings.Contains(full, "clash verge") {
				runningVerge = true
			}
			if strings.Contains(name, "mihomo-party") || strings.Contains(full, "mihomo party") || strings.Contains(full, "mihomo-party") {
				runningParty = true
			}
			if strings.Contains(name, "clash-nyanpasu") || strings.Contains(full, "nyanpasu") {
				runningNyanpasu = true
			}

			if strings.HasPrefix(name, "verge-mihomo") ||
				name == "mihomo.exe" ||
				strings.HasPrefix(name, "mihomo-windows") ||
				strings.HasPrefix(name, "mihomo-alpha") ||
				strings.HasPrefix(name, "clash-meta") ||
				name == "clash-rs.exe" {
				env.CoreRunning = true
				env.CorePID = p.PID
				env.CoreProcessName = p.ExeName
			}

			if name == "clash-verge.exe" || name == "mihomo party.exe" || name == "mihomo-party.exe" || name == "clash nyanpasu.exe" {
				env.GUIRunning = true
			}
		}
	}

	// Inspect Windows Defender Firewall status (read-only registry + SCM)
	if !overrides.ForceFirewallStopped {
		if fw, err := winapi.InspectWindowsFirewall(); err == nil {
			env.FirewallStatus = fw
		}
	}

	// Prefer actively running client when multiple config directories exist
	if runningParty && !runningVerge {
		env.ClientType = ClientMihomoParty
		env.ConfigDir = partyDir
	} else if runningVerge {
		env.ClientType = ClientClashVergeRev
		env.ConfigDir = vergeDir
	} else if runningNyanpasu {
		env.ClientType = ClientClashNyanpasu
		env.ConfigDir = nyanpasuDir
	} else if dirExists(vergeDir) {
		env.ClientType = ClientClashVergeRev
		env.ConfigDir = vergeDir
	} else if dirExists(partyDir) {
		env.ClientType = ClientMihomoParty
		env.ConfigDir = partyDir
	} else if dirExists(nyanpasuDir) {
		env.ClientType = ClientClashNyanpasu
		env.ConfigDir = nyanpasuDir
	}

	// 2. Read-only YAML parsing for port, controller, profiles, DNS, proxy names
	switch env.ClientType {
	case ClientClashVergeRev:
		clashText := readFileText(filepath.Join(env.ConfigDir, "clash-verge.yaml"))
		configText := readFileText(filepath.Join(env.ConfigDir, "config.yaml"))
		vergeText := readFileText(filepath.Join(env.ConfigDir, "verge.yaml"))

		if port, ok := extractInt("mixed-port", clashText); ok {
			env.ProxyPort = port
		} else if port, ok := extractInt("mixed-port", configText); ok {
			env.ProxyPort = port
		} else if port, ok := extractInt("verge_mixed_port", vergeText); ok {
			env.ProxyPort = port
		}
		env.Controller = detectWindowsController(clashText, configText, []string{
			`\\.\pipe\verge-mihomo`,
			`\\.\pipe\clash-verge-service`,
		})

		if profilesText := readFileText(filepath.Join(env.ConfigDir, "profiles.yaml")); profilesText != "" {
			parsed := ParseVergeProfiles(profilesText)
			env.CurrentProfileUID = parsed.UID
			env.CurrentProfileName = parsed.Name
			env.CurrentProfileHost = parsed.Host
			env.CurrentProfileURL = parsed.URL
			env.AvailableProfiles = parsed.Profiles
		}

		dnsEnabled, dnsHost, dnsPort := ExtractDNSListen(clashText)
		if !dnsEnabled && configText != "" {
			dnsEnabled, dnsHost, dnsPort = ExtractDNSListen(configText)
		}
		env.DNSEnabled = dnsEnabled
		env.DNSListenHost = dnsHost
		env.DNSListenPort = dnsPort
		env.SubscriptionProxyNames = ExtractProxyNames(clashText)

	case ClientMihomoParty:
		cfgText := readFileText(filepath.Join(env.ConfigDir, "work", "config.yaml"))
		if cfgText == "" {
			cfgText = readFileText(filepath.Join(env.ConfigDir, "config.yaml"))
		}
		if port, ok := extractInt("mixed-port", cfgText); ok {
			env.ProxyPort = port
		}
		env.DNSEnabled, env.DNSListenHost, env.DNSListenPort = ExtractDNSListen(cfgText)
		env.Controller = detectWindowsController(cfgText, "", []string{
			`\\.\pipe\mihomo-party`,
			`\\.\pipe\MihomoParty\mihomo`,
		})
		if profileText := readFileText(filepath.Join(env.ConfigDir, "profile.yaml")); profileText != "" {
			parsed := ParseVergeProfiles(profileText)
			env.CurrentProfileUID = parsed.UID
			env.CurrentProfileName = parsed.Name
			env.CurrentProfileHost = parsed.Host
			env.CurrentProfileURL = parsed.URL
			env.AvailableProfiles = parsed.Profiles
		}
		env.SubscriptionProxyNames = ExtractProxyNames(cfgText)

	case ClientClashNyanpasu:
		cfgText := readFileText(filepath.Join(env.ConfigDir, "clash-config.yaml"))
		if cfgText == "" {
			cfgText = readFileText(filepath.Join(env.ConfigDir, "config.yaml"))
		}
		if port, ok := extractInt("mixed-port", cfgText); ok {
			env.ProxyPort = port
		}
		env.DNSEnabled, env.DNSListenHost, env.DNSListenPort = ExtractDNSListen(cfgText)
		env.Controller = detectWindowsController(cfgText, "", nil)
		if profileText := readFileText(filepath.Join(env.ConfigDir, "profiles.yaml")); profileText != "" {
			parsed := ParseVergeProfiles(profileText)
			env.CurrentProfileUID = parsed.UID
			env.CurrentProfileName = parsed.Name
			env.CurrentProfileHost = parsed.Host
			env.CurrentProfileURL = parsed.URL
			env.AvailableProfiles = parsed.Profiles
		}
		env.SubscriptionProxyNames = ExtractProxyNames(cfgText)
	}

	ValidateLocalEndpointSafety(&env)

	// 3. Query live controller ONLY when policy permits and endpoint is verified local
	if rt.Shared.Policy() != rt.PolicyLocalMetadataOnly &&
		env.CoreRunning &&
		env.Controller.Kind != rt.ControllerNone &&
		env.ControllerVerifiedLocal &&
		env.UnsafeEndpointReason == "" {

		effDeadline := deadline
		if effDeadline == nil {
			effDeadline = rt.NewMonotonicDeadline(3000)
		}
		if cfgData, err := FastQueryController(env.Controller, "/configs", effDeadline); err == nil {
			var cfgMap map[string]any
			if json.Unmarshal(cfgData, &cfgMap) == nil {
				if mp, ok := cfgMap["mixed-port"].(float64); ok && int(mp) > 0 {
					env.ProxyPort = int(mp)
				}
				if mode, ok := cfgMap["mode"].(string); ok {
					env.Mode = strings.ToLower(strings.TrimSpace(mode))
				}
				if v6, ok := cfgMap["ipv6"].(bool); ok {
					val := v6
					env.CoreIPv6 = &val
				}
				if tun, ok := cfgMap["tun"].(map[string]any); ok {
					if en, ok := tun["enable"].(bool); ok {
						env.TUNEnabled = en
					}
				}
			}
		}
		ValidateLocalEndpointSafety(&env)
		if env.UnsafeEndpointReason == "" {
			ResolveEffectiveRoute(&env, nil, nil, nil, effDeadline)
		}
	}

	// Apply self-test overrides if specified
	if overrides.OverrideProfileUID != "" {
		env.CurrentProfileUID = overrides.OverrideProfileUID
	}
	if overrides.OverrideProfileName != "" {
		env.CurrentProfileName = overrides.OverrideProfileName
	}
	if overrides.OverrideSelectedNode != "" {
		env.SelectedNode = overrides.OverrideSelectedNode
		upper := strings.ToUpper(overrides.OverrideSelectedNode)
		if upper == "DIRECT" || upper == "REJECT" {
			if upper == "DIRECT" {
				env.SelectedNodeType = "Direct"
			} else {
				env.SelectedNodeType = "Reject"
			}
			denied := RouteStatusDenied("节点被覆盖为 " + overrides.OverrideSelectedNode)
			env.BusinessRouteStatus = denied
			for _, h := range AllRequiredHosts {
				env.DestinationRoutes[h] = denied
			}
		}
	}

	return env
}

func detectWindowsController(primaryYAML, secondaryYAML string, candidatePipes []string) rt.ControllerEndpoint {
	// 1. Check explicit external-controller-pipe from YAML
	for _, yamlText := range []string{primaryYAML, secondaryYAML} {
		if pipe, ok := extractString("external-controller-pipe", yamlText); ok && pipe != "" {
			if !strings.HasPrefix(pipe, `\\.\pipe\`) {
				pipe = `\\.\pipe\` + strings.TrimLeft(pipe, `\`)
			}
			if canProbePipe(pipe) {
				return rt.ControllerEndpoint{Kind: rt.ControllerNamedPipe, Path: pipe}
			}
		}
	}

	// 2. Check known Windows Named Pipes for Clash Verge Rev / Mihomo Party
	for _, pipe := range candidatePipes {
		if canProbePipe(pipe) {
			return rt.ControllerEndpoint{Kind: rt.ControllerNamedPipe, Path: pipe}
		}
	}

	// 3. Fall back to TCP external-controller + secret from YAML
	for _, yamlText := range []string{primaryYAML, secondaryYAML} {
		if tcp, ok := extractString("external-controller", yamlText); ok && tcp != "" {
			if host, port, ok := parseHostPort(tcp); ok {
				secret, _ := extractString("secret", yamlText)
				if secret == "" && secondaryYAML != "" && yamlText != secondaryYAML {
					secret, _ = extractString("secret", secondaryYAML)
				}
				return rt.ControllerEndpoint{Kind: rt.ControllerTCP, Host: host, Port: port, Secret: secret}
			}
		}
	}

	// 4. Last resort: check Clash Verge default TCP loopback controller 127.0.0.1:9097 if listening in live mode
	if rt.Shared.Policy() == rt.PolicyLive {
		if IsTCPPortOpen("127.0.0.1", 9097, rt.NewMonotonicDeadline(150)) {
			secret, _ := extractString("secret", primaryYAML)
			return rt.ControllerEndpoint{Kind: rt.ControllerTCP, Host: "127.0.0.1", Port: 9097, Secret: secret}
		}
	}

	return rt.ControllerEndpoint{Kind: rt.ControllerNone}
}

func canProbePipe(pipePath string) bool {
	if rt.Shared.Policy() == rt.PolicyLocalMetadataOnly {
		return false
	}
	conn, err := winapi.DialNamedPipe(pipePath, 120*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func ValidateLocalEndpointSafety(env *Environment) {
	var issues []string
	if env.ProxyPort == int(rt.DefaultGatePort) {
		issues = append(issues, fmt.Sprintf("Clash 代理端口 %d 与本地门禁端口 17897 冲突", env.ProxyPort))
	}
	if env.DNSEnabled {
		if !IsLoopbackHost(env.DNSListenHost) {
			issues = append(issues, fmt.Sprintf("Clash DNS 监听地址非本机回环（%s:%d）", env.DNSListenHost, env.DNSListenPort))
		} else if env.DNSListenPort == int(rt.DefaultGatePort) {
			issues = append(issues, "Clash DNS 端口与本地门禁端口 17897 冲突")
		}
	}
	switch env.Controller.Kind {
	case rt.ControllerNamedPipe:
		lower := strings.ToLower(env.Controller.Path)
		if strings.HasPrefix(lower, `\\.\pipe\`) {
			env.ControllerVerifiedLocal = true
		} else {
			env.ControllerVerifiedLocal = false
			issues = append(issues, "Clash 命名管道控制器非本机路径："+env.Controller.Path)
		}
	case rt.ControllerUnixSocket:
		env.ControllerVerifiedLocal = env.Controller.Path != ""
	case rt.ControllerTCP:
		if IsLoopbackHost(env.Controller.Host) && env.Controller.Port != int(rt.DefaultGatePort) {
			env.ControllerVerifiedLocal = true
		} else {
			env.ControllerVerifiedLocal = false
			issues = append(issues, fmt.Sprintf("Clash 外部控制器非本机回环或与 17897 冲突（%s:%d）", env.Controller.Host, env.Controller.Port))
		}
	default:
		env.ControllerVerifiedLocal = false
	}
	env.UnsafeEndpointReason = strings.Join(issues, "；")
}

// ResolveEffectiveRoute dynamically resolves the explicit three-state route for ALL 7 required destinations
// (3 business + 4 auxiliary). NEVER falls back to GLOBAL in Rule mode, NEVER makes do with a single domain,
// and rejects missing /proxies mappings or proxy-group cycles.
func ResolveEffectiveRoute(
	env *Environment,
	providedProxies map[string]map[string]any,
	providedRules []map[string]any,
	fetcher ControllerFetcher,
	deadline *rt.MonotonicDeadline,
) {
	env.SelectedNode = ""
	env.SelectedNodeType = ""
	env.SelectedNodeDialerProxy = ""
	env.RuleRouteWarning = ""
	env.DestinationRoutes = make(map[string]RouteResolutionStatus)
	env.BusinessRouteStatus = RouteStatusUnverified("尚未完成路由解析")

	setAll := func(s RouteResolutionStatus) {
		for _, h := range AllRequiredHosts {
			env.DestinationRoutes[h] = s
		}
	}

	mode := strings.ToLower(strings.TrimSpace(env.Mode))
	if mode == "" {
		s := RouteStatusUnverified("无法读取 Clash 运行模式 (mode == nil)")
		env.BusinessRouteStatus = s
		setAll(s)
		return
	}
	if mode == "direct" {
		s := RouteStatusDenied("Clash 处于直连模式 (direct)")
		env.BusinessRouteStatus = s
		env.SelectedNode = "DIRECT"
		env.SelectedNodeType = "Direct"
		setAll(s)
		return
	}
	if mode != "global" && mode != "rule" {
		s := RouteStatusUnverified("不支持的 Clash 运行模式：" + mode)
		env.BusinessRouteStatus = s
		setAll(s)
		return
	}

	if fetcher == nil {
		fetcher = FastQueryController
	}

	proxiesMap := providedProxies
	if proxiesMap == nil {
		data, err := fetcher(env.Controller, "/proxies", deadline)
		if err != nil {
			s := RouteStatusUnverified("无法读取或解析 Clash /proxies 接口")
			env.BusinessRouteStatus = s
			setAll(s)
			return
		}
		var root struct {
			Proxies map[string]map[string]any `json:"proxies"`
		}
		if json.Unmarshal(data, &root) != nil || root.Proxies == nil {
			s := RouteStatusUnverified("无法读取或解析 Clash /proxies 接口")
			env.BusinessRouteStatus = s
			setAll(s)
			return
		}
		proxiesMap = root.Proxies
	}

	if mode == "global" {
		status, leaf, leafType, dialer := ResolveChainToLeaf("GLOBAL", proxiesMap)
		env.EffectiveRouteGroup = "GLOBAL"
		env.BusinessRouteStatus = status
		env.SelectedNode = leaf
		env.SelectedNodeType = leafType
		env.SelectedNodeDialerProxy = dialer
		setAll(status)
		return
	}

	// mode == "rule": NEVER fall back to GLOBAL if /rules is unavailable or malformed
	rules := providedRules
	if rules == nil {
		data, err := fetcher(env.Controller, "/rules", deadline)
		if err != nil {
			reason := "Rule 模式下无法读取或解析 /rules（禁止回退 GLOBAL）"
			s := RouteStatusUnverified(reason)
			env.BusinessRouteStatus = s
			env.RuleRouteWarning = reason
			setAll(s)
			return
		}
		var root struct {
			Rules []map[string]any `json:"rules"`
		}
		if json.Unmarshal(data, &root) != nil || root.Rules == nil {
			reason := "Rule 模式下无法读取或解析 /rules（禁止回退 GLOBAL）"
			s := RouteStatusUnverified(reason)
			env.BusinessRouteStatus = s
			env.RuleRouteWarning = reason
			setAll(s)
			return
		}
		rules = root.Rules
	}

	type resolvedDetail struct {
		status   RouteResolutionStatus
		group    string
		leafNode string
		leafType string
		dialer   string
	}
	resolved := make(map[string]resolvedDetail, len(AllRequiredHosts))
	for _, host := range AllRequiredHosts {
		kind, target, rType, rPayload := MatchClashRuleTarget(host, rules)
		switch kind {
		case ruleMatchMatched:
			st, leaf, lt, dialer := ResolveChainToLeaf(target, proxiesMap)
			env.DestinationRoutes[host] = st
			resolved[host] = resolvedDetail{status: st, group: target, leafNode: leaf, leafType: lt, dialer: dialer}
		case ruleMatchIndeterminate:
			reason := fmt.Sprintf("Rule 模式存在无法静态判定的前序规则 %s(%s)，无法确认 %s 路由", rType, rPayload, host)
			s := RouteStatusUnverified(reason)
			env.DestinationRoutes[host] = s
			resolved[host] = resolvedDetail{status: s}
		default:
			reason := fmt.Sprintf("Rule 模式未匹配到 %s 的规则", host)
			s := RouteStatusUnverified(reason)
			env.DestinationRoutes[host] = s
			resolved[host] = resolvedDetail{status: s}
		}
	}

	type verifiedBiz struct {
		host     string
		leaf     string
		group    string
		leafType string
		dialer   string
	}
	var bizList []verifiedBiz
	for _, host := range BusinessHosts {
		d, ok := resolved[host]
		if !ok {
			reason := "业务域名 " + host + " 路由解析缺失"
			env.BusinessRouteStatus = RouteStatusUnverified(reason)
			env.RuleRouteWarning = reason
			return
		}
		switch d.status.Kind {
		case RouteUnverified:
			env.BusinessRouteStatus = d.status
			env.RuleRouteWarning = d.status.Reason
			return
		case RouteDenied:
			env.BusinessRouteStatus = d.status
			env.RuleRouteWarning = d.status.Reason
			env.SelectedNode = d.leafNode
			env.SelectedNodeType = d.leafType
			return
		case RouteVerified:
			bizList = append(bizList, verifiedBiz{
				host:     host,
				leaf:     d.status.LeafNode,
				group:    d.status.RouteGroup,
				leafType: d.leafType,
				dialer:   d.status.DialerProxy,
			})
		}
	}

	uniqueLeaves := make(map[string]struct{})
	for _, b := range bizList {
		uniqueLeaves[b.leaf] = struct{}{}
	}
	if len(uniqueLeaves) != 1 {
		parts := make([]string, 0, len(bizList))
		for _, b := range bizList {
			parts = append(parts, fmt.Sprintf("%s → %s", b.host, b.leaf))
		}
		warn := "Rule 模式下路由分裂：" + strings.Join(parts, "，")
		env.BusinessRouteStatus = RouteStatusDenied(warn)
		env.RuleRouteWarning = warn
		if len(bizList) > 0 {
			env.EffectiveRouteGroup = bizList[0].group
			env.SelectedNode = bizList[0].leaf
		}
		return
	}

	first := bizList[0]
	env.EffectiveRouteGroup = first.group
	env.SelectedNode = first.leaf
	env.SelectedNodeType = first.leafType
	env.SelectedNodeDialerProxy = first.dialer
	env.BusinessRouteStatus = RouteStatusVerified(first.leaf, first.group, first.dialer)
}

func ResolveChainToLeaf(entryGroup string, proxiesMap map[string]map[string]any) (RouteResolutionStatus, string, string, string) {
	current := entryGroup
	visited := make(map[string]bool)

	for depth := 0; depth < 16; depth++ {
		if visited[current] {
			return RouteStatusDenied("代理策略组存在循环引用：" + current), "", "", ""
		}
		visited[current] = true

		upper := strings.ToUpper(current)
		if upper == "DIRECT" {
			return RouteStatusDenied("路由命中直连 (DIRECT)"), "DIRECT", "Direct", ""
		}
		if upper == "REJECT" || upper == "REJECT-DROP" {
			return RouteStatusDenied("路由命中拒绝 (" + current + ")"), current, "Reject", ""
		}

		info, ok := proxiesMap[current]
		if !ok || info == nil {
			return RouteStatusUnverified("策略项「" + current + "」在 /proxies 中缺失映射"), "", "", ""
		}

		typeStr, _ := info["type"].(string)
		if typeStr == "URLTest" || typeStr == "Fallback" || typeStr == "LoadBalance" {
			return RouteStatusDenied(fmt.Sprintf("路径经过动态策略组「%s (%s)」，节点可能自动漂移", current, typeStr)), current, typeStr, ""
		}

		if now, ok := info["now"].(string); ok && now != "" {
			current = now
			continue
		}

		if typeStr == "Selector" || NonLeafNodeTypes[typeStr] {
			return RouteStatusUnverified(fmt.Sprintf("策略项「%s」(%s) 未指向具体固定叶子节点", current, typeStr)), "", typeStr, ""
		}

		dialer, _ := info["dialer-proxy"].(string)
		if dialer != "" {
			if visited[dialer] {
				return RouteStatusDenied("链式代理 dialer-proxy 存在循环引用：" + dialer), "", "", ""
			}
			dialerStatus, _, _, _ := ResolveChainToLeaf(dialer, proxiesMap)
			switch dialerStatus.Kind {
			case RouteUnverified:
				return RouteStatusUnverified(fmt.Sprintf("链式前置代理「%s」未验证：%s", dialer, dialerStatus.Reason)), "", "", ""
			case RouteDenied:
				return RouteStatusDenied(fmt.Sprintf("链式前置代理「%s」非法：%s", dialer, dialerStatus.Reason)), "", "", ""
			}
		}

		return RouteStatusVerified(current, entryGroup, dialer), current, typeStr, dialer
	}

	return RouteStatusDenied("代理策略组嵌套深度超过上限（可能存在循环）：" + current), "", "", ""
}

type ruleMatchKind int

const (
	ruleMatchNoMatch ruleMatchKind = iota
	ruleMatchMatched
	ruleMatchIndeterminate
)

func MatchClashRuleTarget(domain string, rules []map[string]any) (ruleMatchKind, string, string, string) {
	lowerDomain := strings.ToLower(domain)
	for _, rule := range rules {
		rawType, ok1 := rule["type"].(string)
		proxy, ok2 := rule["proxy"].(string)
		if !ok1 || !ok2 {
			return ruleMatchIndeterminate, "", "MALFORMED", ""
		}
		rType := strings.ToUpper(strings.TrimSpace(rawType))
		payloadStr, _ := rule["payload"].(string)
		payload := strings.ToLower(strings.TrimSpace(payloadStr))

		switch rType {
		case "DOMAIN":
			if lowerDomain == payload {
				return ruleMatchMatched, proxy, rType, payload
			}
		case "DOMAIN-SUFFIX":
			if lowerDomain == payload || strings.HasSuffix(lowerDomain, "."+payload) {
				return ruleMatchMatched, proxy, rType, payload
			}
		case "DOMAIN-KEYWORD":
			if payload != "" && strings.Contains(lowerDomain, payload) {
				return ruleMatchMatched, proxy, rType, payload
			}
		case "MATCH", "FINAL":
			return ruleMatchMatched, proxy, rType, payload
		default:
			return ruleMatchIndeterminate, "", rType, payload
		}
	}
	return ruleMatchNoMatch, "", "", ""
}

// ReadAvailableProfiles reads selectable Clash subscriptions from local Windows config dirs (read-only).
func ReadAvailableProfiles(preferred ClientType) []config.ClashProfileInfo {
	appData := os.Getenv("APPDATA")
	vergePath := filepath.Join(appData, "io.github.clash-verge-rev.clash-verge-rev", "profiles.yaml")
	partyPath := filepath.Join(appData, "mihomo-party", "profile.yaml")
	nyanPath := filepath.Join(appData, "clash-nyanpasu", "profiles.yaml")

	candidates := []string{vergePath, partyPath, nyanPath}
	if preferred == ClientMihomoParty {
		candidates = []string{partyPath, vergePath, nyanPath}
	}
	for _, p := range candidates {
		if text := readFileText(p); text != "" {
			parsed := ParseVergeProfiles(text)
			if len(parsed.Profiles) > 0 {
				return parsed.Profiles
			}
		}
	}
	return nil
}

type ParsedProfiles struct {
	UID      string
	Name     string
	Host     string
	URL      string
	Profiles []config.ClashProfileInfo
}

func ParseVergeProfiles(text string) ParsedProfiles {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	currentUID, _ := extractString("current", text)
	auxTypes := map[string]bool{"merge": true, "script": true, "rules": true, "proxies": true, "groups": true}

	type rawItem struct {
		uid  string
		typ  string
		name string
		host string
		url  string
	}

	var rawItems []rawItem
	var active *rawItem
	itemIndent := 0
	ignoredNestedIndent := -1

	flushActive := func() {
		if active != nil && active.uid != "" {
			rawItems = append(rawItems, *active)
		}
		active = nil
		ignoredNestedIndent = -1
	}

	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := leadingSpacesCount(line)

		if (strings.HasPrefix(trimmed, "- uid:") || strings.HasPrefix(trimmed, "- id:")) && (active == nil || indent <= itemIndent) {
			flushActive()
			parts := strings.SplitN(trimmed, ":", 2)
			val := ""
			if len(parts) == 2 {
				val = strings.Trim(strings.TrimSpace(parts[1]), `'"`)
			}
			active = &rawItem{uid: val}
			itemIndent = indent
			ignoredNestedIndent = -1
			continue
		}

		if active == nil {
			continue
		}

		if indent < itemIndent || (indent == itemIndent && !strings.HasPrefix(trimmed, "-")) {
			flushActive()
			continue
		}
		if indent == itemIndent && strings.HasPrefix(trimmed, "- ") {
			flushActive()
			continue
		}

		if ignoredNestedIndent >= 0 {
			if indent > ignoredNestedIndent || (indent == ignoredNestedIndent && strings.HasPrefix(trimmed, "-")) {
				continue
			}
			ignoredNestedIndent = -1
		}

		if strings.HasPrefix(trimmed, "-") {
			continue
		}
		colon := strings.IndexByte(trimmed, ':')
		if colon < 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:colon])
		valRaw := strings.TrimSpace(trimmed[colon+1:])
		if valRaw == "" {
			ignoredNestedIndent = indent
			continue
		}
		val := strings.Trim(valRaw, `'"`)
		switch key {
		case "type":
			active.typ = strings.ToLower(val)
		case "name":
			if val != "" && val != "null" {
				active.name = val
			}
		case "url":
			if val != "" && val != "null" {
				active.url = val
				if u, err := url.Parse(val); err == nil && u.Hostname() != "" {
					active.host = u.Hostname()
				}
			}
		}
	}
	flushActive()

	var profiles []config.ClashProfileInfo
	for _, it := range rawItems {
		isCurrent := currentUID != "" && it.uid == currentUID
		if auxTypes[it.typ] && !isCurrent {
			continue
		}
		isSelectable := it.typ == "remote" || it.typ == "local" || it.url != "" || it.name != "" || isCurrent
		if !isSelectable {
			continue
		}
		profiles = append(profiles, config.ClashProfileInfo{
			UID:       it.uid,
			Name:      it.name,
			Host:      it.host,
			URL:       it.url,
			IsCurrent: isCurrent,
		})
	}

	res := ParsedProfiles{Profiles: profiles}
	if currentUID == "" {
		return res
	}
	res.UID = currentUID
	for _, it := range rawItems {
		if it.uid == currentUID {
			res.Name = it.name
			res.Host = it.host
			res.URL = it.url
			break
		}
	}
	return res
}

func ExtractDNSListen(yamlText string) (bool, string, int) {
	yamlText = strings.ReplaceAll(yamlText, "\r\n", "\n")
	inDNS := false
	enabled := false
	host := "127.0.0.1"
	port := 53
	for _, line := range strings.Split(yamlText, "\n") {
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, "#") && strings.Contains(line, ":") {
			topKey := strings.TrimSpace(strings.SplitN(line, ":", 2)[0])
			inDNS = (topKey == "dns")
			continue
		}
		if inDNS {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "enable:") {
				v := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "enable:")))
				enabled = (v == "true")
			} else if strings.HasPrefix(trimmed, "listen:") {
				v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "listen:")), `'"`)
				if h, p, ok := parseHostPort(v); ok {
					host = h
					port = p
				}
			}
		}
	}
	return enabled, host, port
}

func ExtractProxyNames(yamlText string) []string {
	yamlText = strings.ReplaceAll(yamlText, "\r\n", "\n")
	inProxies := false
	var names []string
	for _, line := range strings.Split(yamlText, "\n") {
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "#") && strings.Contains(line, ":") {
			topKey := strings.TrimSpace(strings.SplitN(line, ":", 2)[0])
			inProxies = (topKey == "proxies")
			continue
		}
		if inProxies {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "- name:") {
				n := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "- name:")), `'"`)
				if n != "" {
					names = append(names, n)
				}
			}
		}
	}
	return names
}

func leadingSpacesCount(s string) int {
	n := 0
	for _, ch := range s {
		if ch == ' ' {
			n++
		} else if ch == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func extractString(key, text string) (string, bool) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "#") {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		k := strings.TrimSpace(line[:colon])
		if k == key {
			v := strings.Trim(strings.TrimSpace(line[colon+1:]), `'"`)
			return v, true
		}
	}
	return "", false
}

func extractInt(key, text string) (int, bool) {
	s, ok := extractString(key, text)
	if !ok {
		return 0, false
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseHostPort(value string) (string, int, bool) {
	cleaned := strings.TrimSpace(value)
	colon := strings.LastIndexByte(cleaned, ':')
	if cleaned == "" || colon < 0 || colon == len(cleaned)-1 {
		return "", 0, false
	}
	hostRaw := strings.TrimSpace(cleaned[:colon])
	portStr := strings.TrimSpace(cleaned[colon+1:])
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	if hostRaw == "" || hostRaw == "0.0.0.0" {
		hostRaw = "127.0.0.1"
	}
	return hostRaw, port, true
}

func dirExists(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func readFileText(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}
