package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/check"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/clash"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/config"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/gate"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/guard"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/ipmask"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/lock"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/logger"
	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/winapi"
)

func boolPtr(v bool) *bool { return &v }

// T2: Deterministic 26-scenario isolated checklist & per-host outbound count suite (--self-test)
func runSelfTests() int {
	tempPaths, err := config.MakeIsolatedTempRun("T2-" + rt.NewID()[:8])
	if err != nil {
		fmt.Printf("[FAIL] Failed to create isolated temp run dir: %v\n", err)
		return 1
	}
	config.SetWriteProtectLivePaths(true)
	config.SetCurrentPaths(tempPaths)
	rt.Shared.ResetForTesting(rt.PolicyStrictLoopbackAllowlist)
	defer func() {
		config.CleanupTempRun(tempPaths)
		config.SetCurrentPaths(config.LivePaths())
		config.SetWriteProtectLivePaths(false)
		rt.Shared.SetPolicy(rt.PolicyLive)
	}()

	fmt.Println("==================================================")
	fmt.Println("T2: 确定性 26 场景隔离核验与按主机外联计数测试 (--self-test)")
	fmt.Println("==================================================")

	baseCfg := config.DefaultConfig()
	baseCfg.ExpectedIP = "203.0.113.209"
	baseCfg.ExpectedCountry = "JP"
	baseCfg.MinScore = 85.0
	baseCfg.ExpectedProfileUID = "TEST_UID_001"
	baseCfg.ExpectedProfileName = "TestSub"
	baseCfg.RequireGlobalMode = true
	baseCfg.RequireFirewall = true
	baseCfg.EnableDirectIPv6Probe = false

	healthyProxies := map[string]map[string]any{
		"GLOBAL":        {"type": "Selector", "now": "JP-STATIC-01"},
		"CLAUDE-GRP":    {"type": "Selector", "now": "JP-STATIC-01"},
		"AUX-GRP":       {"type": "Selector", "now": "JP-STATIC-01"},
		"CHAIN-GRP":     {"type": "Selector", "now": "JP-CHAIN-LEAF"},
		"JP-STATIC-01":  {"type": "Shadowsocks"},
		"JP-ALT-02":     {"type": "Shadowsocks"},
		"JP-RELAY-01":   {"type": "Shadowsocks"},
		"JP-CHAIN-LEAF": {"type": "Shadowsocks", "dialer-proxy": "JP-RELAY-01"},
	}

	healthyFW := winapi.FirewallStatus{
		ServiceRunning: true,
		DomainEnabled:  true,
		PrivateEnabled: true,
		PublicEnabled:  true,
		RuleCount:      8,
		HasBlockNonLB:  true,
		HasBlockUpdate: true,
	}

	makeHealthyEnv := func(mode string, coreRunning bool, coreIPv6 *bool, fwHealthy bool, uid, name string, tun bool, proxies map[string]map[string]any, rules []map[string]any) clash.Environment {
		env := clash.NewEnvironment()
		env.ClientType = clash.ClientClashVergeRev
		env.ConfigDir = tempPaths.AppDataDir
		env.ProxyPort = 27897
		env.DNSEnabled = true
		env.DNSListenHost = "127.0.0.1"
		env.DNSListenPort = 1053
		env.Controller = rt.ControllerEndpoint{Kind: rt.ControllerTCP, Host: "127.0.0.1", Port: 29090}
		env.ControllerVerifiedLocal = true
		env.CoreRunning = coreRunning
		env.CoreProcessName = "verge-mihomo.exe"
		if coreRunning {
			env.CorePID = 42001
		}
		if fwHealthy {
			env.FirewallStatus = healthyFW
		}
		env.CurrentProfileUID = uid
		env.CurrentProfileName = name
		env.Mode = mode
		env.TUNEnabled = tun
		env.CoreIPv6 = coreIPv6
		env.SubscriptionProxyNames = []string{"JP-STATIC-01", "JP-ALT-02", "JP-RELAY-01", "JP-CHAIN-LEAF"}
		if coreRunning {
			clash.ResolveEffectiveRoute(&env, proxies, rules, func(rt.ControllerEndpoint, string, *rt.MonotonicDeadline) ([]byte, error) {
				return nil, fmt.Errorf("mock controller disabled")
			}, nil)
		}
		return env
	}

	goodProxy := winapi.ParseWinProxyServer(true, "http=127.0.0.1:27897;https=127.0.0.1:27897")
	offProxy := winapi.ParseWinProxyServer(false, "")

	type mockOpts struct {
		sysProxy      winapi.SystemProxyConfig
		globalIPv6s   []string
		portOpen      bool
		traceIP       string
		traceCountry  string
		scoreStatus   int
		scoreValue    float64
		dnsResolverIP string
		geoResponses  map[string]check.HTTPProbeResult
	}
	defaultOpts := func() mockOpts {
		return mockOpts{
			sysProxy:      goodProxy,
			portOpen:      true,
			traceIP:       "203.0.113.209",
			traceCountry:  "JP",
			scoreStatus:   200,
			scoreValue:    92.0,
			dnsResolverIP: "198.51.100.20",
			geoResponses: map[string]check.HTTPProbeResult{
				"ip-api.com": {ExitCode: 0, Body: `{"status":"success","countryCode":"JP","isp":"ExampleJP"}`},
				"ipinfo.io":  {ExitCode: 0, Body: "JP"},
				"ipwho.is":   {ExitCode: 0, Body: `{"country_code":"JP"}`},
			},
		}
	}

	makeDeps := func(env clash.Environment, rec *check.OutboundAttemptRecorder, o mockOpts) check.Dependencies {
		return check.Dependencies{
			DetectEnvironment: func(clash.TestOverrides) clash.Environment { return env },
			IsTCPPortOpen:     func(string, int, *rt.MonotonicDeadline) bool { return o.portOpen },
			ReadSystemProxy:   func() (winapi.SystemProxyConfig, error) { return o.sysProxy, nil },
			ListInterfaceAddrs: func() ([]string, bool, error) {
				return o.globalIPv6s, false, nil
			},
			FetchViaProxy: func(targetURL string, _ int, _ int, _ bool, _ int, _ *rt.EpochCancellationToken, _ rt.GateActivityChecker, _, _ func()) check.HTTPProbeResult {
				switch {
				case strings.Contains(targetURL, "claude.ai/cdn-cgi/trace") || strings.Contains(targetURL, "anthropic.com/cdn-cgi/trace"):
					return check.HTTPProbeResult{ExitCode: 0, Body: fmt.Sprintf("ip=%s\nloc=%s\ncolo=NRT\n", o.traceIP, o.traceCountry), ElapsedMs: 15}
				case targetURL == "https://ipinfo.io/ip":
					return check.HTTPProbeResult{ExitCode: 0, Body: o.traceIP + "\n", ElapsedMs: 12}
				case strings.Contains(targetURL, "ip.net.coffee/api/iprisk/"):
					if o.scoreStatus != 200 {
						return check.HTTPProbeResult{ExitCode: 22, StatusCode: o.scoreStatus}
					}
					return check.HTTPProbeResult{ExitCode: 0, Body: fmt.Sprintf(`{"trust_score":%.1f,"cidr":"203.0.113.0/24","countryCode":"JP"}`, o.scoreValue)}
				case strings.Contains(targetURL, "ip-api.com"):
					if r, ok := o.geoResponses["ip-api.com"]; ok {
						return r
					}
					return check.HTTPProbeResult{ExitCode: 22}
				case strings.Contains(targetURL, "ipinfo.io/"):
					if r, ok := o.geoResponses["ipinfo.io"]; ok {
						return r
					}
					return check.HTTPProbeResult{ExitCode: 22}
				case strings.Contains(targetURL, "ipwho.is/"):
					if r, ok := o.geoResponses["ipwho.is"]; ok {
						return r
					}
					return check.HTTPProbeResult{ExitCode: 22}
				default:
					return check.HTTPProbeResult{ExitCode: 22}
				}
			},
			ProbeStatusViaProxy: func(string, int, int) check.HTTPProbeResult {
				return check.HTTPProbeResult{ExitCode: 0, StatusCode: 405, Body: "405", ElapsedMs: 10}
			},
			QueryDNSTXT: func(_ string, _ int, _ rt.TransportProto, domain string, _ time.Duration) ([]string, error) {
				if domain == "whoami.ds.akahelp.net" {
					return []string{fmt.Sprintf("ns %s", o.dnsResolverIP)}, nil
				}
				return []string{o.dnsResolverIP}, nil
			},
			ProbeDirectIPv6: func(int) check.HTTPProbeResult { return check.HTTPProbeResult{ExitCode: -3} },
			IsPIDAlive:      func(uint32) bool { return true },
			Recorder:        rec,
		}
	}

	passedCount := 0
	var failedList []string

	sameSet := func(a, b []int) bool {
		if len(a) != len(b) {
			return false
		}
		aa := append([]int(nil), a...)
		bb := append([]int(nil), b...)
		sort.Ints(aa)
		sort.Ints(bb)
		for i := range aa {
			if aa[i] != bb[i] {
				return false
			}
		}
		return true
	}

	verify := func(id string, cfg config.GuardConfig, env clash.Environment, deps check.Dependencies, rec *check.OutboundAttemptRecorder, expectFail, expectPass []int, extra func([]check.CheckItem, *check.OutboundAttemptRecorder) string) {
		_, items := check.RunAllChecks(cfg, clash.TestOverrides{}, deps, nil, nil)
		var actFail, actPass []int
		for _, it := range items {
			if it.Status == check.StatusFailed {
				actFail = append(actFail, it.ID)
			} else if it.Status == check.StatusPassed {
				actPass = append(actPass, it.ID)
			}
		}
		var errs []string
		if !sameSet(actFail, expectFail) {
			errs = append(errs, fmt.Sprintf("expected failed=%v, actual=%v", expectFail, actFail))
		}
		if !sameSet(actPass, expectPass) {
			errs = append(errs, fmt.Sprintf("expected passed=%v, actual=%v", expectPass, actPass))
		}
		if rec.CountCategory(check.CatDirectIPv6) != 0 {
			errs = append(errs, "directIPv6 count must be 0")
		}
		if extra != nil {
			if msg := extra(items, rec); msg != "" {
				errs = append(errs, msg)
			}
		}
		if len(errs) == 0 {
			passedCount++
			fmt.Printf("  [PASS] %-4s | passed=%d/%d failed=%v\n", id, len(actPass), len(items), actFail)
		} else {
			failedList = append(failedList, id+": "+strings.Join(errs, "; "))
			fmt.Printf("  [FAIL] %-4s | %s\n", id, strings.Join(errs, "; "))
		}
	}

	clearCache := func() { _ = os.Remove(config.CurrentPaths().ScoreCachePath()) }

	// S1: All 9 healthy
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		verify("S1", baseCfg, env, makeDeps(env, rec, defaultOpts()), rec, nil, []int{1, 2, 3, 4, 5, 6, 7, 8, 9}, func(items []check.CheckItem, r *check.OutboundAttemptRecorder) string {
			if !check.CanSafeLaunch(false, items) {
				return "canSafeLaunch must be true"
			}
			for _, h := range []string{"claude.ai", "anthropic.com", "api.anthropic.com", "ipinfo.io", "ip.net.coffee"} {
				if r.CountHost(h) < 1 {
					return "missing outbound count for " + h
				}
			}
			return ""
		})
	}

	// S2: Clash core stopped -> 0 outbound attempts
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", false, nil, true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		o := defaultOpts()
		o.portOpen = false
		verify("S2", baseCfg, env, makeDeps(env, rec, o), rec, []int{1, 3, 4, 5, 6, 7, 8}, []int{2, 9}, func(items []check.CheckItem, r *check.OutboundAttemptRecorder) string {
			if r.TotalCount() != 0 {
				return fmt.Sprintf("expected 0 outbound, got %d", r.TotalCount())
			}
			return ""
		})
	}

	// S3: Profile UID mismatch
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), true, "WRONG_UID", "OtherSub", false, healthyProxies, nil)
		verify("S3", baseCfg, env, makeDeps(env, rec, defaultOpts()), rec, []int{2}, []int{1, 3, 4, 5, 6, 7, 8, 9}, nil)
	}

	// S4: System proxy & TUN both off
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		o := defaultOpts()
		o.sysProxy = offProxy
		verify("S4", baseCfg, env, makeDeps(env, rec, o), rec, []int{3}, []int{1, 2, 4, 5, 6, 7, 8, 9}, nil)
	}

	// S5: Exit IP mismatch + score 503
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		o := defaultOpts()
		o.traceIP = "198.51.100.99"
		o.scoreStatus = 503
		verify("S5", baseCfg, env, makeDeps(env, rec, o), rec, []int{4, 5, 8}, []int{1, 2, 3, 6, 7, 9}, func(items []check.CheckItem, _ *check.OutboundAttemptRecorder) string {
			if items[4].AllowsManualConfirm {
				return "manual confirm must be false when exit IP failed"
			}
			return ""
		})
	}

	// S6: Score too low (50 < 85)
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		o := defaultOpts()
		o.scoreValue = 50.0
		verify("S6", baseCfg, env, makeDeps(env, rec, o), rec, []int{5}, []int{1, 2, 3, 4, 6, 7, 8, 9}, func(items []check.CheckItem, _ *check.OutboundAttemptRecorder) string {
			if items[4].AllowsManualConfirm {
				return "manual confirm must be false on low score"
			}
			return ""
		})
	}

	// S7: Score 503 + empty cache + exit IP passed -> manual confirm passes
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		o := defaultOpts()
		o.scoreStatus = 503
		verify("S7", baseCfg, env, makeDeps(env, rec, o), rec, []int{5}, []int{1, 2, 3, 4, 6, 7, 8, 9}, func(items []check.CheckItem, _ *check.OutboundAttemptRecorder) string {
			if !items[4].AllowsManualConfirm {
				return "manual confirm must be allowed on 503 when exit IP passed"
			}
			if !check.ApplyManualScoreOverride(items, 5) || !check.CanSafeLaunch(false, items) {
				return "manual override failed"
			}
			return ""
		})
	}

	// S8: Score 503 + valid 24h cache
	clearCache()
	check.SaveScoreCache("203.0.113.209", 91.0, "203.0.113.0/24", "JP")
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		o := defaultOpts()
		o.scoreStatus = 503
		verify("S8", baseCfg, env, makeDeps(env, rec, o), rec, nil, []int{1, 2, 3, 4, 5, 6, 7, 8, 9}, func(items []check.CheckItem, _ *check.OutboundAttemptRecorder) string {
			if !strings.Contains(items[4].MeasuredValue, "24h缓存") {
				return "#5 must indicate 24h缓存"
			}
			return ""
		})
	}

	// S9: DNS geo returns HK (restricted)
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		o := defaultOpts()
		o.geoResponses = map[string]check.HTTPProbeResult{
			"ip-api.com": {ExitCode: 0, Body: `{"status":"success","countryCode":"HK","isp":"HKISP"}`},
		}
		verify("S9", baseCfg, env, makeDeps(env, rec, o), rec, []int{6}, []int{1, 2, 3, 4, 5, 7, 8, 9}, nil)
	}

	// S10a: Public IPv6 present
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		o := defaultOpts()
		o.globalIPv6s = []string{"2001:db8::42"}
		verify("S10a", baseCfg, env, makeDeps(env, rec, o), rec, []int{7}, []int{1, 2, 3, 4, 5, 6, 8, 9}, nil)
	}

	// S10b: coreIPv6 == nil -> fail-closed
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, nil, true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		verify("S10b", baseCfg, env, makeDeps(env, rec, defaultOpts()), rec, []int{7}, []int{1, 2, 3, 4, 5, 6, 8, 9}, nil)
	}

	// S11: requireGlobalMode=true + mode=rule (even with valid 24h cache -> 0 outbound & #5 fails)
	clearCache()
	check.SaveScoreCache("203.0.113.209", 95.0, "203.0.113.0/24", "JP")
	{
		rec := check.NewOutboundAttemptRecorder()
		rules := []map[string]any{{"type": "MATCH", "payload": "", "proxy": "CLAUDE-GRP"}}
		env := makeHealthyEnv("rule", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, rules)
		verify("S11", baseCfg, env, makeDeps(env, rec, defaultOpts()), rec, []int{4, 5, 6, 8}, []int{1, 2, 3, 7, 9}, func(_ []check.CheckItem, r *check.OutboundAttemptRecorder) string {
			if r.TotalCount() != 0 {
				return fmt.Sprintf("S11 must have 0 outbound, got %d", r.TotalCount())
			}
			return ""
		})
	}

	// S12a: Rule mode route split
	clearCache()
	{
		cfg := baseCfg
		cfg.RequireGlobalMode = false
		rec := check.NewOutboundAttemptRecorder()
		rules := []map[string]any{
			{"type": "DOMAIN", "payload": "claude.ai", "proxy": "JP-STATIC-01"},
			{"type": "DOMAIN", "payload": "anthropic.com", "proxy": "JP-ALT-02"},
			{"type": "MATCH", "payload": "", "proxy": "JP-STATIC-01"},
		}
		env := makeHealthyEnv("rule", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, rules)
		verify("S12a", cfg, env, makeDeps(env, rec, defaultOpts()), rec, []int{4, 5, 6, 8}, []int{1, 2, 3, 7, 9}, func(items []check.CheckItem, r *check.OutboundAttemptRecorder) string {
			if r.TotalCount() != 0 || !strings.Contains(items[7].Detail, "路由分裂") {
				return "S12a must block with 0 outbound and 路由分裂"
			}
			return ""
		})
	}

	// S12b: Rule mode dialer-proxy chain passes all 9
	clearCache()
	{
		cfg := baseCfg
		cfg.RequireGlobalMode = false
		rec := check.NewOutboundAttemptRecorder()
		rules := []map[string]any{{"type": "MATCH", "payload": "", "proxy": "CHAIN-GRP"}}
		env := makeHealthyEnv("rule", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, rules)
		verify("S12b", cfg, env, makeDeps(env, rec, defaultOpts()), rec, nil, []int{1, 2, 3, 4, 5, 6, 7, 8, 9}, func(items []check.CheckItem, _ *check.OutboundAttemptRecorder) string {
			if !strings.Contains(items[7].MeasuredValue, "链式:") {
				return "#8 must show 链式:"
			}
			return ""
		})
	}

	// S13a: requireFirewall=true + firewall missing
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), false, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		verify("S13a", baseCfg, env, makeDeps(env, rec, defaultOpts()), rec, []int{9}, []int{1, 2, 3, 4, 5, 6, 7, 8}, nil)
	}

	// S13b: requireFirewall=false + firewall missing -> 8/8 pass
	clearCache()
	{
		cfg := baseCfg
		cfg.RequireFirewall = false
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), false, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		verify("S13b", cfg, env, makeDeps(env, rec, defaultOpts()), rec, nil, []int{1, 2, 3, 4, 5, 6, 7, 8}, func(items []check.CheckItem, _ *check.OutboundAttemptRecorder) string {
			if len(items) != 8 || !check.CanSafeLaunch(false, items) {
				return "expected 8 items passing"
			}
			return ""
		})
	}

	// S14: mode == "" (nil)
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		verify("S14", baseCfg, env, makeDeps(env, rec, defaultOpts()), rec, []int{4, 5, 6, 8}, []int{1, 2, 3, 7, 9}, func(_ []check.CheckItem, r *check.OutboundAttemptRecorder) string {
			if r.TotalCount() != 0 {
				return "S14 must have 0 outbound"
			}
			return ""
		})
	}

	// S15: Selector missing `now`
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		noNow := map[string]map[string]any{"GLOBAL": {"type": "Selector"}}
		env := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, noNow, nil)
		verify("S15", baseCfg, env, makeDeps(env, rec, defaultOpts()), rec, []int{4, 5, 6, 8}, []int{1, 2, 3, 7, 9}, func(_ []check.CheckItem, r *check.OutboundAttemptRecorder) string {
			if r.TotalCount() != 0 {
				return "S15 must have 0 outbound"
			}
			return ""
		})
	}

	// S16: Rule mode + /rules unavailable -> MUST NOT fall back to GLOBAL
	clearCache()
	{
		cfg := baseCfg
		cfg.RequireGlobalMode = false
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("rule", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		verify("S16", cfg, env, makeDeps(env, rec, defaultOpts()), rec, []int{4, 5, 6, 8}, []int{1, 2, 3, 7, 9}, func(_ []check.CheckItem, r *check.OutboundAttemptRecorder) string {
			if r.TotalCount() != 0 {
				return "S16 must have 0 outbound"
			}
			return ""
		})
	}

	// S17: Rule mode partial business domains
	clearCache()
	{
		cfg := baseCfg
		cfg.RequireGlobalMode = false
		rec := check.NewOutboundAttemptRecorder()
		partial := []map[string]any{
			{"type": "DOMAIN", "payload": "claude.ai", "proxy": "CLAUDE-GRP"},
			{"type": "DOMAIN", "payload": "anthropic.com", "proxy": "CLAUDE-GRP"},
		}
		env := makeHealthyEnv("rule", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, partial)
		verify("S17", cfg, env, makeDeps(env, rec, defaultOpts()), rec, []int{4, 5, 6, 8}, []int{1, 2, 3, 7, 9}, func(_ []check.CheckItem, r *check.OutboundAttemptRecorder) string {
			if r.TotalCount() != 0 {
				return "S17 must have 0 outbound"
			}
			return ""
		})
	}

	// S18: Cyclic proxy group
	clearCache()
	{
		rec := check.NewOutboundAttemptRecorder()
		cyclic := map[string]map[string]any{
			"GLOBAL": {"type": "Selector", "now": "GRP-A"},
			"GRP-A":  {"type": "Selector", "now": "GRP-B"},
			"GRP-B":  {"type": "Selector", "now": "GRP-A"},
		}
		env := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, cyclic, nil)
		verify("S18", baseCfg, env, makeDeps(env, rec, defaultOpts()), rec, []int{4, 5, 6, 8}, []int{1, 2, 3, 7, 9}, func(_ []check.CheckItem, r *check.OutboundAttemptRecorder) string {
			if r.TotalCount() != 0 {
				return "S18 must have 0 outbound"
			}
			return ""
		})
	}

	// S19: Auxiliary hosts route to DIRECT -> 0 requests to ipinfo.io & ip.net.coffee
	clearCache()
	{
		cfg := baseCfg
		cfg.RequireGlobalMode = false
		rec := check.NewOutboundAttemptRecorder()
		rules := []map[string]any{
			{"type": "DOMAIN", "payload": "ipinfo.io", "proxy": "DIRECT"},
			{"type": "DOMAIN", "payload": "ip.net.coffee", "proxy": "DIRECT"},
			{"type": "MATCH", "payload": "", "proxy": "CLAUDE-GRP"},
		}
		env := makeHealthyEnv("rule", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, rules)
		verify("S19", cfg, env, makeDeps(env, rec, defaultOpts()), rec, []int{5}, []int{1, 2, 3, 4, 6, 7, 8, 9}, func(_ []check.CheckItem, r *check.OutboundAttemptRecorder) string {
			if r.CountHost("ipinfo.io") != 0 || r.CountHost("ip.net.coffee") != 0 {
				return "auxiliary DIRECT hosts must have 0 requests"
			}
			return ""
		})
	}

	// S20: Preceding RULE-SET/GEOSITE -> indeterminate -> fail-closed with 0 outbound
	clearCache()
	{
		cfg := baseCfg
		cfg.RequireGlobalMode = false
		rec := check.NewOutboundAttemptRecorder()
		rules := []map[string]any{
			{"type": "RULE-SET", "payload": "direct-list", "proxy": "DIRECT"},
			{"type": "MATCH", "payload": "", "proxy": "CLAUDE-GRP"},
		}
		env := makeHealthyEnv("rule", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, rules)
		verify("S20", cfg, env, makeDeps(env, rec, defaultOpts()), rec, []int{4, 5, 6, 8}, []int{1, 2, 3, 7, 9}, func(_ []check.CheckItem, r *check.OutboundAttemptRecorder) string {
			if r.TotalCount() != 0 {
				return "S20 must have 0 outbound"
			}
			return ""
		})
	}

	// S21: Multi-subscription allowlist accepts & rejects + redacts tokens
	clearCache()
	{
		cfg := baseCfg
		cfg.AllowedProfiles = []config.AllowedSubscriptionProfile{
			{URL: "http://198.51.100.10:8080/sub-alpha-secret111", Host: "198.51.100.10", Name: "Sub-A", UID: "UID_A"},
			{URL: "http://198.51.100.20:8080/sub-beta-secret222", Host: "198.51.100.20", Name: "Sub-B", UID: "UID_B"},
		}
		cfg.NormalizeAndSyncAllowedProfiles()
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), true, "UID_B", "Sub-B", false, healthyProxies, nil)
		env.CurrentProfileHost = "198.51.100.20"
		env.CurrentProfileURL = "http://198.51.100.20:8080/sub-beta-secret222"
		verify("S21", cfg, env, makeDeps(env, rec, defaultOpts()), rec, nil, []int{1, 2, 3, 4, 5, 6, 7, 8, 9}, func(items []check.CheckItem, _ *check.OutboundAttemptRecorder) string {
			if strings.Contains(items[1].Detail, "secret222") {
				return "raw token leaked in #2 detail"
			}
			return ""
		})
	}

	// S22: CRLF Clash profiles.yaml parsing + legacy JSON migration + IP/Secret redaction
	clearCache()
	{
		sampleYAML := "current: UID_TWO\r\nitems:\r\n- uid: Merge\r\n  type: merge\r\n  name: null\r\n- uid: UID_ONE\r\n  type: remote\r\n  name: Line-One\r\n  url: http://198.51.100.10:8080/sub-one-111111\r\n- uid: UID_TWO\r\n  type: remote\r\n  name: Line-Two\r\n  url: http://198.51.100.20:8080/sub-two-222222\r\n"
		parsed := clash.ParseVergeProfiles(sampleYAML)
		var migrated config.GuardConfig
		_ = json.Unmarshal([]byte(`{"expectedIP":"203.0.113.209","expectedProfileURL":"http://198.51.100.10:8080/sub-one-111111","expectedProfileUID":"UID_ONE"}`), &migrated)
		var emptyCfg config.GuardConfig
		_ = json.Unmarshal([]byte(`{"expectedIP":"203.0.113.209","allowedProfiles":[]}`), &emptyCfg)

		san := logger.Sanitize("Bearer sk-ant-secret123 https://user:pass@198.51.100.5/sub-abc12345?token=xyz 12:18:24 127.0.0.1 2606:4700:4700::1111")
		rec := check.NewOutboundAttemptRecorder()
		env := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		verify("S22", baseCfg, env, makeDeps(env, rec, defaultOpts()), rec, nil, []int{1, 2, 3, 4, 5, 6, 7, 8, 9}, func(_ []check.CheckItem, _ *check.OutboundAttemptRecorder) string {
			if parsed.UID != "UID_TWO" || len(parsed.Profiles) != 2 {
				return "YAML CRLF parse failed"
			}
			if len(migrated.AllowedProfiles) != 1 || len(emptyCfg.EffectiveAllowedProfiles()) != 0 {
				return "JSON migration / empty fail-closed failed"
			}
			if strings.Contains(san, "sk-ant-secret123") || strings.Contains(san, "pass@") || strings.Contains(san, "xyz") ||
				!strings.Contains(san, "12:18:24") || !strings.Contains(san, "127.0.0.1") ||
				!strings.Contains(san, "****:****:4700::1111") {
				return "Sanitizer/IPMasker mismatch: " + san
			}
			return ""
		})
	}

	// S23: Onboarding ProbeCurrentExitForSetup fail-closed on direct, blocks CN, passes JP
	clearCache()
	{
		recDirect := check.NewOutboundAttemptRecorder()
		directEnv := makeHealthyEnv("direct", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		_, errDirect := check.ProbeCurrentExitForSetup(baseCfg, makeDeps(directEnv, recDirect, defaultOpts()))

		recCN := check.NewOutboundAttemptRecorder()
		cnEnv := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		oCN := defaultOpts()
		oCN.traceCountry = "CN"
		_, errCN := check.ProbeCurrentExitForSetup(baseCfg, makeDeps(cnEnv, recCN, oCN))

		recOK := check.NewOutboundAttemptRecorder()
		okEnv := makeHealthyEnv("global", true, boolPtr(false), true, "TEST_UID_001", "TestSub", false, healthyProxies, nil)
		resOK, errOK := check.ProbeCurrentExitForSetup(baseCfg, makeDeps(okEnv, recOK, defaultOpts()))

		recV := check.NewOutboundAttemptRecorder()
		verify("S23", baseCfg, okEnv, makeDeps(okEnv, recV, defaultOpts()), recV, nil, []int{1, 2, 3, 4, 5, 6, 7, 8, 9}, func(_ []check.CheckItem, _ *check.OutboundAttemptRecorder) string {
			if errDirect == nil || recDirect.TotalCount() != 0 {
				return "direct setup probe must block with 0 outbound"
			}
			if errCN == nil || !strings.Contains(errCN.Error(), "CN") {
				return "CN setup probe must block restricted region"
			}
			if errOK != nil || resOK.IP != "203.0.113.209" || resOK.Country != "JP" {
				return "valid JP setup probe failed"
			}
			return ""
		})
	}

	// S24: Windows WinINet ProxyServer parser test (single-server & per-scheme)
	{
		p1 := winapi.ParseWinProxyServer(true, "127.0.0.1:7897")
		p2 := winapi.ParseWinProxyServer(true, "http=http://localhost:7897;https=127.0.0.1:7897")
		p3 := winapi.ParseWinProxyServer(false, "127.0.0.1:7897")
		if !p1.Enabled || p1.HTTPPort != 7897 || p1.HTTPSPort != 7897 ||
			!p2.Enabled || p2.HTTPHost != "127.0.0.1" || p2.HTTPSPort != 7897 ||
			p3.Enabled {
			failedList = append(failedList, "S24: WinINet ProxyServer parser failed")
			fmt.Println("  [FAIL] S24  | WinINet ProxyServer parser failed")
		} else {
			passedCount++
			fmt.Println("  [PASS] S24  | WinINet ProxyServer parser verified")
		}
	}

	// S25: Live write-protection guard rejects writing to LivePaths during isolated tests
	{
		errWrite := config.WriteAtomicPrivate(config.LivePaths().ConfigPath(), []byte("{}"))
		if errWrite == nil {
			failedList = append(failedList, "S25: write protection failed to block LivePaths write")
			fmt.Println("  [FAIL] S25  | write protection failed")
		} else {
			passedCount++
			fmt.Println("  [PASS] S25  | WriteProtectLivePaths blocked live config write")
		}
	}

	// S26: IPv4/IPv6 CIDR & IPMasker edge cases
	{
		masked := ipmask.MaskPublicIPs("exit 203.0.113.209 local 192.168.1.5 fake 198.18.0.1 time 09:30:15 v6 2001:db8::1 link fe80::1")
		if !strings.Contains(masked, "***.***.113.209") || !strings.Contains(masked, "192.168.1.5") ||
			!strings.Contains(masked, "198.18.0.1") || !strings.Contains(masked, "09:30:15") ||
			!strings.Contains(masked, "****:****::1") || !strings.Contains(masked, "fe80::1") {
			failedList = append(failedList, "S26: IPMasker edge case failed: "+masked)
			fmt.Println("  [FAIL] S26  | IPMasker edge case failed")
		} else {
			passedCount++
			fmt.Println("  [PASS] S26  | IPMasker & CIDR edge cases verified")
		}
	}

	fmt.Printf("\nT2 Result: %d passed, %d failed\n", passedCount, len(failedList))
	if len(failedList) > 0 {
		for _, f := range failedList {
			fmt.Println("  - " + f)
		}
		return 1
	}
	return 0
}

// T3: 250ms zero-subprocess fast watchdog, node drift, mode switch & stale-budget cutoff (--test-fast-watchdog)
func runFastWatchdogTests() int {
	tempPaths, err := config.MakeIsolatedTempRun("T3-" + rt.NewID()[:8])
	if err != nil {
		fmt.Printf("[FAIL] temp dir: %v\n", err)
		return 1
	}
	config.SetWriteProtectLivePaths(true)
	config.SetCurrentPaths(tempPaths)
	rt.Shared.ResetForTesting(rt.PolicyStrictLoopbackAllowlist)
	defer func() {
		config.CleanupTempRun(tempPaths)
		config.SetCurrentPaths(config.LivePaths())
		config.SetWriteProtectLivePaths(false)
		rt.Shared.SetPolicy(rt.PolicyLive)
	}()

	fmt.Println("==================================================")
	fmt.Println("T3: 250ms 零子进程快速看门狗与失联超时测试 (--test-fast-watchdog)")
	fmt.Println("==================================================")

	var mu sync.Mutex
	mode := "global"
	node := "TEST-JP-01"
	hang := false

	mux := http.NewServeMux()
	mux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		m, h := mode, hang
		mu.Unlock()
		if h {
			time.Sleep(2 * time.Second)
		}
		fmt.Fprintf(w, `{"mode":%q,"mixed-port":7897,"ipv6":false,"tun":{"enable":true}}`, m)
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n, h := node, hang
		mu.Unlock()
		if h {
			time.Sleep(2 * time.Second)
		}
		fmt.Fprintf(w, `{"proxies":{"GLOBAL":{"type":"Selector","now":%q},%q:{"type":"Shadowsocks"}}}`, n, n)
	})
	mux.HandleFunc("/rules", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"rules":[]}`)
	})

	ctrlLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("[FAIL] listen mock controller: %v\n", err)
		return 1
	}
	defer ctrlLn.Close()
	ctrlPort := ctrlLn.Addr().(*net.TCPAddr).Port
	ctrlSrv := &http.Server{Handler: mux}
	go func() { _ = ctrlSrv.Serve(ctrlLn) }()
	defer ctrlSrv.Close()

	ctrlEP := rt.ControllerEndpoint{Kind: rt.ControllerTCP, Host: "127.0.0.1", Port: ctrlPort}
	rt.Shared.PublishController(ctrlEP)
	rt.Shared.PublishConnectTarget("127.0.0.1", ctrlPort, rt.ProtoTCP)

	pg := guard.NewProcessGuard(true, 0)
	pg.FastCheckBudgetMs = 400
	cfg := config.DefaultConfig()
	cfg.RequireGlobalMode = true
	cfg.RequireFirewall = false

	env := clash.NewEnvironment()
	env.ProxyPort = ctrlPort
	env.Controller = ctrlEP
	env.ControllerVerifiedLocal = true
	env.CoreRunning = true
	env.Mode = "global"
	env.SelectedNode = "TEST-JP-01"

	deps := check.LiveDependencies()
	deps.IsPIDAlive = func(uint32) bool { return true }

	// 1) Healthy tick
	if v := pg.RunZeroSubprocessFastCheck(cfg, env, "TEST-JP-01", rt.NewMonotonicDeadline(600), deps); v != "" {
		fmt.Printf("[FAIL] healthy tick failed: %s\n", v)
		return 1
	}
	fmt.Println("  [PASS] T3.1 Healthy zero-subprocess tick passed")

	// 2) Node drift detected
	mu.Lock()
	node = "TEST-US-99"
	mu.Unlock()
	if v := pg.RunZeroSubprocessFastCheck(cfg, env, "TEST-JP-01", rt.NewMonotonicDeadline(600), deps); !strings.Contains(v, "TEST-US-99") {
		fmt.Printf("[FAIL] node drift not caught: %q\n", v)
		return 1
	}
	fmt.Println("  [PASS] T3.2 Node drift caught immediately")

	// 3) Mode switch to direct detected
	mu.Lock()
	node = "TEST-JP-01"
	mode = "direct"
	mu.Unlock()
	if v := pg.RunZeroSubprocessFastCheck(cfg, env, "TEST-JP-01", rt.NewMonotonicDeadline(600), deps); !strings.Contains(v, "直连") {
		fmt.Printf("[FAIL] direct mode switch not caught: %q\n", v)
		return 1
	}
	fmt.Println("  [PASS] T3.3 Direct mode switch caught immediately")

	// 4) Hanging controller fails within MonotonicDeadline budget
	mu.Lock()
	mode = "global"
	hang = true
	mu.Unlock()
	start := time.Now()
	v := pg.RunZeroSubprocessFastCheck(cfg, env, "TEST-JP-01", rt.NewMonotonicDeadline(250), deps)
	elapsed := time.Since(start)
	if v == "" || elapsed > 1200*time.Millisecond {
		fmt.Printf("[FAIL] hanging controller failed budget: v=%q elapsed=%v\n", v, elapsed)
		return 1
	}
	fmt.Printf("  [PASS] T3.4 Hanging controller timed out fail-closed in %dms\n", elapsed.Milliseconds())
	return 0
}

// T4: Exclusive bind, instant TCP RST cutoff & PortReleaseLease enforcement (--test-gate-cutoff)
func runGateCutoffTests() int {
	tempPaths, err := config.MakeIsolatedTempRun("T4-" + rt.NewID()[:8])
	if err != nil {
		fmt.Printf("[FAIL] temp dir: %v\n", err)
		return 1
	}
	config.SetWriteProtectLivePaths(true)
	config.SetCurrentPaths(tempPaths)
	rt.Shared.ResetForTesting(rt.PolicyStrictLoopbackAllowlist)
	defer func() {
		config.CleanupTempRun(tempPaths)
		config.SetCurrentPaths(config.LivePaths())
		config.SetWriteProtectLivePaths(false)
		rt.Shared.SetPolicy(rt.PolicyLive)
	}()

	fmt.Println("==================================================")
	fmt.Println("T4: 独占门禁、毫秒级 TCP RST 断流与释放租约测试 (--test-gate-cutoff)")
	fmt.Println("==================================================")

	// Start mock loopback echo upstream
	upLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("[FAIL] upstream listen: %v\n", err)
		return 1
	}
	defer upLn.Close()
	upPort := upLn.Addr().(*net.TCPAddr).Port
	rt.Shared.PublishConnectTarget("127.0.0.1", upPort, rt.ProtoTCP)
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc := bufio.NewScanner(conn)
				for sc.Scan() {
					_, _ = fmt.Fprintf(conn, "ACK:%s\n", sc.Text())
				}
			}(c)
		}
	}()

	// 1) Forbid binding 17897 in isolated test mode
	gForbidden := gate.NewLocalGateProxy(rt.DefaultGatePort, 1)
	if err := gForbidden.OpenGate(upPort, true); err == nil {
		fmt.Println("[FAIL] isolated mode allowed binding 17897")
		return 1
	}
	fmt.Println("  [PASS] T4.1 Port 17897 strictly forbidden in isolated mode")

	// 2) Open ephemeral gate & verify proxied round-trip
	g := gate.NewLocalGateProxy(0, 2)
	gatePort, err := g.OpenEphemeralGate(upPort, true)
	if err != nil {
		fmt.Printf("[FAIL] open ephemeral gate: %v\n", err)
		return 1
	}
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", gatePort), time.Second)
	if err != nil {
		fmt.Printf("[FAIL] dial gate: %v\n", err)
		return 1
	}
	defer conn.Close()
	_, _ = fmt.Fprintln(conn, "PING1")
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "ACK:PING1" {
		fmt.Printf("[FAIL] gate roundtrip: line=%q err=%v\n", line, err)
		return 1
	}
	fmt.Println("  [PASS] T4.2 Proxied data path verified")

	// 3) Instant cutoff -> active TCP connection gets EOF/RST immediately & new connections rejected
	start := time.Now()
	handle := g.InitiateImmediateCutoff(true)
	if !handle.WaitForListenerCancelled(1500) {
		fmt.Println("[FAIL] listener did not cancel cleanly")
		return 1
	}
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, readErr := conn.Read(buf)
	if readErr == nil {
		fmt.Println("[FAIL] active connection remained open after cutoff")
		return 1
	}
	if c2, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", gatePort), 250*time.Millisecond); err == nil {
		_ = c2.Close()
		fmt.Println("[FAIL] new connection accepted after cutoff")
		return 1
	}
	fmt.Printf("  [PASS] T4.3 Immediate TCP RST cutoff & new connection rejection in %dms\n", time.Since(start).Milliseconds())

	// 4) PortReleaseLease blocks rebind until probesDrained is completed
	gRebind := gate.NewLocalGateProxy(gatePort, 3)
	if err := gRebind.OpenGate(upPort, true); err == nil {
		fmt.Println("[FAIL] rebind succeeded while probesDrained=false")
		return 1
	}
	rt.Shared.CompleteProbesDrained(gatePort, g.OwnerEpoch, g.GateInstanceID)
	if err := gRebind.OpenGate(upPort, true); err != nil {
		fmt.Printf("[FAIL] rebind failed after full lease release: %v\n", err)
		return 1
	}
	h2 := gRebind.InitiateImmediateCutoff(false)
	_ = h2.WaitForListenerCancelled(1000)
	fmt.Println("  [PASS] T4.4 PortReleaseLease blocked early rebind & allowed clean post-drain rebind")
	return 0
}

// T5: Multi-session lifecycle, single-session close, watchdog kill & zero leaked children/temp dirs (--test-lifecycle)
func runLifecycleTests() int {
	tempPaths, err := config.MakeIsolatedTempRun("T5-" + rt.NewID()[:8])
	if err != nil {
		fmt.Printf("[FAIL] temp dir: %v\n", err)
		return 1
	}
	config.SetWriteProtectLivePaths(true)
	config.SetCurrentPaths(tempPaths)
	rt.Shared.ResetForTesting(rt.PolicyStrictLoopbackAllowlist)
	defer func() {
		config.CleanupTempRun(tempPaths)
		config.SetCurrentPaths(config.LivePaths())
		config.SetWriteProtectLivePaths(false)
		rt.Shared.SetPolicy(rt.PolicyLive)
	}()

	fmt.Println("==================================================")
	fmt.Println("T5: 多会话并发、单会话关闭与看门狗全生命周期测试 (--test-lifecycle)")
	fmt.Println("==================================================")

	// Echo upstream
	upLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Printf("[FAIL] upstream: %v\n", err)
		return 1
	}
	defer upLn.Close()
	upPort := upLn.Addr().(*net.TCPAddr).Port
	rt.Shared.PublishConnectTarget("127.0.0.1", upPort, rt.ProtoTCP)
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) { defer conn.Close(); _, _ = bufio.NewReader(conn).ReadBytes('\n') }(c)
		}
	}()

	// Healthy controller
	ctrlMux := http.NewServeMux()
	ctrlMux.HandleFunc("/configs", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"mode":"global","mixed-port":7897,"ipv6":false,"tun":{"enable":true}}`)
	})
	ctrlMux.HandleFunc("/proxies", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"proxies":{"GLOBAL":{"type":"Selector","now":"JP-1"},"JP-1":{"type":"Shadowsocks"}}}`)
	})
	ctrlLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer ctrlLn.Close()
	ctrlPort := ctrlLn.Addr().(*net.TCPAddr).Port
	ctrlSrv := &http.Server{Handler: ctrlMux}
	go func() { _ = ctrlSrv.Serve(ctrlLn) }()
	defer ctrlSrv.Close()
	ctrlEP := rt.ControllerEndpoint{Kind: rt.ControllerTCP, Host: "127.0.0.1", Port: ctrlPort}
	rt.Shared.PublishController(ctrlEP)
	rt.Shared.PublishConnectTarget("127.0.0.1", ctrlPort, rt.ProtoTCP)

	selfExe, _ := os.Executable()
	pg := guard.NewProcessGuard(true, 0)
	pg.FastWatchdogIntervalMs = 200
	pg.NetworkProbeIntervalSec = 60
	pg.Dependencies = check.LiveDependencies()
	pg.Dependencies.IsPIDAlive = func(uint32) bool { return true }
	pg.SandboxClientLauncher = func(_ string, gatePort uint16, _ config.GuardConfig) (*guard.SandboxChildOwner, error) {
		cmd := exec.Command(selfExe, "--internal-sandbox-client", "127.0.0.1", fmt.Sprintf("%d", gatePort), "--mode", "hold")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return guard.NewSandboxChildOwner(cmd, "sandbox-client"), nil
	}

	var slamOrderMu sync.Mutex
	var order []string
	pg.OnGateSlammedHook = func() {
		slamOrderMu.Lock()
		order = append(order, "gate-slam")
		slamOrderMu.Unlock()
	}
	pg.OnProcessKillStartedHook = func() {
		slamOrderMu.Lock()
		order = append(order, "proc-kill")
		slamOrderMu.Unlock()
	}

	cfg := config.DefaultConfig()
	cfg.RequireFirewall = false
	env := clash.NewEnvironment()
	env.ProxyPort = upPort
	env.Controller = ctrlEP
	env.ControllerVerifiedLocal = true
	env.CoreRunning = true
	env.Mode = "global"
	env.SelectedNode = "JP-1"

	// Launch 2 concurrent sessions sharing the same gate
	s1, err := pg.Launch(config.LaunchTargetDesktop, cfg, env)
	if err != nil {
		fmt.Printf("[FAIL] launch s1: %v\n", err)
		return 1
	}
	s2, err := pg.Launch(config.LaunchTargetCLI, cfg, env)
	if err != nil {
		fmt.Printf("[FAIL] launch s2: %v\n", err)
		return 1
	}
	fmt.Printf("  [PASS] T5.1 Launched 2 concurrent sessions sharing gate :%d (PIDs %d, %d)\n", pg.ActiveGatePort(), s1.PID, s2.PID)

	// Close s1 only -> s2 & gate remain alive
	pg.CloseSession(s1.ID, true)
	if pg.ActiveGatePort() == 0 {
		fmt.Println("[FAIL] closing s1 closed shared gate while s2 still active")
		return 1
	}
	fmt.Println("  [PASS] T5.2 Single-session close kept s2 & shared gate alive")

	// Trigger watchdog violation -> gate slams BEFORE process kill, full teardown succeeds, 0 leaked children
	rep := pg.TriggerWatchdogViolationForTest("simulated node drift", true)
	if rep == nil || !rep.AllSucceeded() {
		fmt.Printf("[FAIL] teardown report incomplete: %+v\n", rep)
		return 1
	}
	slamOrderMu.Lock()
	orderOK := len(order) >= 2 && order[0] == "gate-slam" && order[1] == "proc-kill"
	slamOrderMu.Unlock()
	if !orderOK {
		fmt.Printf("[FAIL] expected gate-slam before proc-kill, got %v\n", order)
		return 1
	}
	if rem := rt.Shared.RemainingChildOwnerCount(); rem != 0 {
		fmt.Printf("[FAIL] leaked child owners: %d\n", rem)
		return 1
	}
	fmt.Printf("  [PASS] T5.3 Watchdog cut gate before killing children, full drain in %dms, 0 leaked children\n", rep.ElapsedMs)
	return 0
}

// T6: Local read-only live audit (--live-check: 0 external packets, 0 writes)
func runLiveReadOnlyAudit() int {
	rt.Shared.SetPolicy(rt.PolicyLocalMetadataOnly)
	config.SetWriteProtectLivePaths(true)
	defer func() {
		config.SetWriteProtectLivePaths(false)
		rt.Shared.SetPolicy(rt.PolicyLive)
	}()

	env := clash.Detect(clash.TestOverrides{}, nil)
	bins := lock.DiscoverBinaries()
	fmt.Println("==================================================")
	fmt.Println("T6: 本地只读环境审计 (--live-check | 0 外网发包 / 0 磁盘写入)")
	fmt.Println("==================================================")
	paths := config.CurrentPaths()
	storageLabel := "Standard (" + paths.AppDataDir + ")"
	if paths.IsPortable {
		storageLabel = "Portable Green (" + paths.AppDataDir + ")"
	}
	fmt.Printf("Storage Mode       : %s\n", storageLabel)
	fmt.Printf("Clash Client       : %s\n", env.ClientType)
	fmt.Printf("Clash Core Running : %v (%s PID=%d)\n", env.CoreRunning, env.CoreProcessName, env.CorePID)
	fmt.Printf("Proxy Port         : 127.0.0.1:%d\n", env.ProxyPort)
	fmt.Printf("Controller         : %s (local=%v)\n", env.Controller.DisplayDescription(), env.ControllerVerifiedLocal)
	fmt.Printf("Current Profile    : %s (%s)\n", env.CurrentProfileName, env.CurrentProfileUID)
	fmt.Printf("Windows Firewall   : service=%v private=%v public=%v rules=%d\n",
		env.FirewallStatus.ServiceRunning, env.FirewallStatus.PrivateEnabled, env.FirewallStatus.PublicEnabled, env.FirewallStatus.RuleCount)
	fmt.Printf("Claude Desktop     : %d binary(ies), locked=%v\n", len(bins.DesktopPaths), lock.IsDesktopLocked())
	fmt.Printf("Claude Code CLI    : %d binary(ies), locked=%v\n", len(bins.CLIPaths), lock.IsCLILocked())
	return 0
}
