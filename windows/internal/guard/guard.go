package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/check"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/clash"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/config"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/firewall"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/gate"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/ipmask"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/lock"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/logger"
	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/winapi"
)

type ManagedSession struct {
	ID        string              `json:"id"`
	Target    config.LaunchTarget `json:"target"`
	PID       uint32              `json:"pid"`
	StartedAt time.Time           `json:"startedAt"`
	Workdir   string              `json:"workdir,omitempty"`
}

type TeardownReport struct {
	Epoch             uint64
	ListenerCancelled bool
	ProbesDrained     bool
	ClientsReaped     bool
	ElapsedMs         int
}

func (r TeardownReport) AllSucceeded() bool {
	return r.ListenerCancelled && r.ProbesDrained && r.ClientsReaped
}

// SandboxChildOwner provides single-owner bounded child process reclamation for isolated tests.
type SandboxChildOwner struct {
	ID    string
	PID   uint32
	Label string

	cmd           *exec.Cmd
	mu            sync.Mutex
	terminated    bool
	exitCode      int
	exitCh        chan struct{}
	onNaturalExit func(int)
}

func NewSandboxChildOwner(cmd *exec.Cmd, label string) *SandboxChildOwner {
	id := rt.NewID()
	pid := uint32(0)
	if cmd.Process != nil {
		pid = uint32(cmd.Process.Pid)
	}
	o := &SandboxChildOwner{
		ID:     id,
		PID:    pid,
		Label:  label,
		cmd:    cmd,
		exitCh: make(chan struct{}),
	}
	rt.Shared.RegisterChildOwner(id)
	go func() {
		err := cmd.Wait()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				code = 1
			}
		}
		o.markTerminated(code)
	}()
	return o
}

func (o *SandboxChildOwner) SetOnNaturalExit(cb func(int)) {
	o.mu.Lock()
	already := o.terminated
	code := o.exitCode
	o.onNaturalExit = cb
	o.mu.Unlock()
	if already && cb != nil {
		cb(code)
	}
}

func (o *SandboxChildOwner) IsTerminated() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.terminated
}

func (o *SandboxChildOwner) markTerminated(code int) {
	o.mu.Lock()
	if o.terminated {
		o.mu.Unlock()
		return
	}
	o.terminated = true
	o.exitCode = code
	cb := o.onNaturalExit
	close(o.exitCh)
	o.mu.Unlock()

	rt.Shared.UnregisterChildOwner(o.ID)
	if cb != nil {
		cb(code)
	}
}

func (o *SandboxChildOwner) TerminateAndReap(freezeFirst bool, timeoutMs int) bool {
	o.mu.Lock()
	if o.terminated {
		o.mu.Unlock()
		return true
	}
	pid := o.PID
	proc := o.cmd.Process
	o.mu.Unlock()

	if pid > 0 && int(pid) != os.Getpid() {
		if freezeFirst {
			_ = winapi.SuspendProcess(pid)
		}
		if proc != nil {
			_ = proc.Kill()
		} else {
			_ = winapi.TerminateProcess(pid, 1)
		}
	}
	if timeoutMs <= 0 {
		timeoutMs = 1500
	}
	select {
	case <-o.exitCh:
		return true
	case <-time.After(time.Duration(timeoutMs) * time.Millisecond):
		return o.IsTerminated()
	}
}

type Phase int

const (
	PhaseIdle Phase = iota
	PhaseOpening
	PhaseActive
)

type trackedEntry struct {
	session       ManagedSession
	job           winapi.JobHandle
	sandboxOwner  *SandboxChildOwner
	tempFiles     []string
	desktopLocked bool // true if we unlocked Claude.exe for this desktop session and must re-lock on teardown
}

type gateOpenWaiter struct {
	launchID string
	ch       chan gateOpenResult
}

type gateOpenResult struct {
	gate  *gate.LocalGateProxy
	epoch uint64
	err   error
}

// ProcessGuard manages the exclusive local gate, Windows Job Object sessions, and 5-layer real-time watchdog.
type ProcessGuard struct {
	SandboxMode             bool
	FixedGatePort           uint16
	Dependencies            check.Dependencies
	FastWatchdogIntervalMs  int
	StaleThresholdMs        int
	FastCheckBudgetMs       int
	NetworkProbeIntervalSec int
	ListenerCancelTimeoutMs int
	ProbeDrainTimeoutMs     int

	// Test / instrumentation hooks (nil in production)
	SandboxClientLauncher       func(gateURL string, gatePort uint16, cfg config.GuardConfig) (*SandboxChildOwner, error)
	OnGateCreatedForTest        func(g *gate.LocalGateProxy, epoch uint64)
	OnGateSlammedHook           func()
	OnProcessKillStartedHook    func()
	OnTeardownCompleted         func(TeardownReport)
	ProbeBeforeLockBarrier      func()
	ProbeBetweenRetryBarrier    func()
	TestBypassFastCheckInRemote bool

	// UI callbacks
	OnSessionsChanged      func([]ManagedSession)
	OnWatchdogCheckPassed  func(time.Time, string)
	OnWatchdogAlertKilled  func(string)

	mu                   sync.Mutex
	phase                Phase
	lifecycleEpoch       uint64
	activeGate           *gate.LocalGateProxy
	openingGate          *gate.LocalGateProxy
	activeToken          *rt.EpochCancellationToken
	entries              map[string]*trackedEntry
	pendingLaunches      map[string]struct{}
	gateOpenWaiters      []gateOpenWaiter
	activeEpochLastOK    time.Time
	inFlightFastCheck    bool
	inFlightNetworkProbe bool
	pinnedNode           string
	pinnedEnv            *clash.Environment
	activeConfig         *config.GuardConfig
	watcherStopCh        chan struct{}

	reportMu       sync.Mutex
	reportsByEpoch map[uint64]TeardownReport
	latestReport   *TeardownReport
}

func NewProcessGuard(sandboxMode bool, fixedGatePort uint16) *ProcessGuard {
	return &ProcessGuard{
		SandboxMode:             sandboxMode,
		FixedGatePort:           fixedGatePort,
		Dependencies:            check.LiveDependencies(),
		FastWatchdogIntervalMs:  250,
		StaleThresholdMs:        1500,
		FastCheckBudgetMs:       800,
		NetworkProbeIntervalSec: 15,
		ListenerCancelTimeoutMs: 2000,
		ProbeDrainTimeoutMs:     2000,
		entries:                 make(map[string]*trackedEntry),
		pendingLaunches:         make(map[string]struct{}),
		reportsByEpoch:          make(map[uint64]TeardownReport),
	}
}

func (pg *ProcessGuard) ActiveGatePort() uint16 {
	pg.mu.Lock()
	defer pg.mu.Unlock()
	if pg.activeGate == nil {
		return 0
	}
	return pg.activeGate.ListenPort()
}

func (pg *ProcessGuard) CurrentEpoch() uint64 {
	pg.mu.Lock()
	defer pg.mu.Unlock()
	return pg.lifecycleEpoch
}

func (pg *ProcessGuard) ActiveGateForTest() *gate.LocalGateProxy {
	pg.mu.Lock()
	defer pg.mu.Unlock()
	return pg.activeGate
}

func (pg *ProcessGuard) Launch(target config.LaunchTarget, cfg config.GuardConfig, env clash.Environment) (ManagedSession, error) {
	if pg.SandboxMode {
		if pg.FixedGatePort == rt.DefaultGatePort {
			return ManagedSession{}, errors.New("沙箱模式严禁绑定生产端口 17897")
		}
		if pg.SandboxClientLauncher == nil {
			return ManagedSession{}, errors.New("沙箱模式缺少 SandboxClientLauncher，禁止启动实机 Claude")
		}
	} else if target == config.LaunchTargetDesktop {
		pg.mu.Lock()
		var existing *ManagedSession
		for _, e := range pg.entries {
			if e.session.Target == config.LaunchTargetDesktop {
				s := e.session
				existing = &s
				break
			}
		}
		pg.mu.Unlock()
		if existing != nil && pg.Dependencies.IsPIDAlive(existing.PID) {
			winapi.BringProcessWindowToFront(existing.PID)
			logger.Shared.Info(fmt.Sprintf("受守护的 Claude 桌面端 (PID %d) 已在运行，已切换到前台", existing.PID))
			return *existing, nil
		}
	}

	launchID := rt.NewID()
	var activeGate *gate.LocalGateProxy
	var openEpoch uint64

	pg.mu.Lock()
	switch pg.phase {
	case PhaseActive:
		pg.pendingLaunches[launchID] = struct{}{}
		activeGate = pg.activeGate
		openEpoch = pg.lifecycleEpoch
		pg.mu.Unlock()

	case PhaseOpening:
		waiterCh := make(chan gateOpenResult, 1)
		pg.gateOpenWaiters = append(pg.gateOpenWaiters, gateOpenWaiter{launchID: launchID, ch: waiterCh})
		pg.mu.Unlock()
		res := <-waiterCh
		if res.err != nil {
			return ManagedSession{}, res.err
		}
		activeGate = res.gate
		openEpoch = res.epoch

	default:
		pg.lifecycleEpoch++
		newEpoch := pg.lifecycleEpoch
		pg.phase = PhaseOpening
		pg.pendingLaunches[launchID] = struct{}{}
		pg.pinnedNode = env.SelectedNode
		envCopy := env
		cfgCopy := cfg
		pg.pinnedEnv = &envCopy
		pg.activeConfig = &cfgCopy

		newGate := gate.NewLocalGateProxy(pg.FixedGatePort, newEpoch)
		newGate.OnSlamShutHook = pg.OnGateSlammedHook
		pg.openingGate = newGate
		if pg.OnGateCreatedForTest != nil {
			pg.OnGateCreatedForTest(newGate, newEpoch)
		}
		pg.mu.Unlock()

		// Open listener OFF mutex
		var openErr error
		if pg.FixedGatePort == 0 {
			_, openErr = newGate.OpenEphemeralGate(env.ProxyPort, false)
		} else {
			openErr = newGate.OpenGate(env.ProxyPort, false)
		}

		pg.mu.Lock()
		if openErr != nil {
			delete(pg.pendingLaunches, launchID)
			if pg.openingGate == newGate {
				pg.openingGate = nil
			}
			if pg.lifecycleEpoch == newEpoch {
				pg.phase = PhaseIdle
				pg.clearPinnedLocked()
			}
			cutoff := newGate.InitiateImmediateCutoff(false)
			go func() { _ = cutoff.WaitForListenerCancelled(pg.ListenerCancelTimeoutMs) }()
			waiters := pg.gateOpenWaiters
			pg.gateOpenWaiters = nil
			pg.mu.Unlock()
			for _, w := range waiters {
				w.ch <- gateOpenResult{err: openErr}
			}
			logger.Shared.Error("开启本地门禁中继失败：" + openErr.Error())
			return ManagedSession{}, openErr
		}

		if pg.lifecycleEpoch != newEpoch || pg.phase != PhaseOpening || pg.openingGate != newGate || !newGate.CommitAcceptance(newEpoch) {
			delete(pg.pendingLaunches, launchID)
			if pg.openingGate == newGate {
				pg.openingGate = nil
			}
			err := errors.New("门禁开启提交前代次已失效")
			cutoff := newGate.InitiateImmediateCutoff(false)
			go func() { _ = cutoff.WaitForListenerCancelled(pg.ListenerCancelTimeoutMs) }()
			waiters := pg.gateOpenWaiters
			pg.gateOpenWaiters = nil
			pg.mu.Unlock()
			for _, w := range waiters {
				w.ch <- gateOpenResult{err: err}
			}
			return ManagedSession{}, err
		}

		pg.openingGate = nil
		pg.activeGate = newGate
		pg.activeToken = rt.NewEpochCancellationToken(newEpoch, newGate.GateInstanceID, newGate.ListenPort())
		pg.phase = PhaseActive
		pg.activeEpochLastOK = time.Now()
		pg.inFlightFastCheck = false
		pg.inFlightNetworkProbe = false
		pg.startAllWatchersLocked(cfgCopy, envCopy, newEpoch)

		waiters := pg.gateOpenWaiters
		pg.gateOpenWaiters = nil
		for _, w := range waiters {
			pg.pendingLaunches[w.launchID] = struct{}{}
		}
		pg.mu.Unlock()

		for _, w := range waiters {
			w.ch <- gateOpenResult{gate: newGate, epoch: newEpoch}
		}
		activeGate = newGate
		openEpoch = newEpoch
	}

	// Step 2: Spawn child process OFF mutex
	gateURL := activeGate.ProxyURL()
	var entry *trackedEntry
	var spawnErr error

	if pg.SandboxMode {
		owner, err := pg.SandboxClientLauncher(gateURL, activeGate.ListenPort(), cfg)
		if err != nil {
			spawnErr = err
		} else {
			entry = &trackedEntry{
				session: ManagedSession{
					ID:        rt.NewID(),
					Target:    target,
					PID:       owner.PID,
					StartedAt: time.Now(),
				},
				sandboxOwner: owner,
			}
		}
	} else {
		switch target {
		case config.LaunchTargetDesktop:
			entry, spawnErr = pg.spawnWindowsDesktopApp(gateURL, openEpoch)
		case config.LaunchTargetCLI:
			entry, spawnErr = pg.spawnWindowsCLITerminal(gateURL, cfg, openEpoch)
		}
	}

	// Step 3: Commit spawned entry
	if spawnErr != nil {
		pg.mu.Lock()
		delete(pg.pendingLaunches, launchID)
		if pg.lifecycleEpoch == openEpoch && len(pg.entries) == 0 && len(pg.pendingLaunches) == 0 {
			pg.invalidateEpochLocked(false, "", nil)
		}
		pg.mu.Unlock()
		return ManagedSession{}, spawnErr
	}

	pg.mu.Lock()
	delete(pg.pendingLaunches, launchID)
	if pg.lifecycleEpoch != openEpoch || pg.phase != PhaseActive {
		pg.mu.Unlock()
		pg.reapSingleEntry(entry, true)
		return ManagedSession{}, errors.New("子进程派生期间守护代次已失效，已立即回收")
	}
	if entry.sandboxOwner != nil && entry.sandboxOwner.IsTerminated() {
		if len(pg.entries) == 0 && len(pg.pendingLaunches) == 0 {
			pg.invalidateEpochLocked(false, "", nil)
		}
		pg.mu.Unlock()
		pg.cleanupFiles(entry.tempFiles)
		return ManagedSession{}, errors.New("子进程启动后即刻退出，已关闭门禁")
	}

	pg.entries[entry.session.ID] = entry
	snapshot := pg.sortedSessionsLocked()
	pg.mu.Unlock()

	if entry.sandboxOwner != nil {
		sid := entry.session.ID
		spid := entry.session.PID
		entry.sandboxOwner.SetOnNaturalExit(func(int) {
			pg.handleSessionExitedNaturally(sid, spid, "沙箱会话", openEpoch)
		})
	} else {
		// Monitor live Windows Desktop/CLI process exit via OS WaitForSingleObject
		sid := entry.session.ID
		spid := entry.session.PID
		label := entry.session.Target.DisplayName()
		go pg.monitorLiveSessionExit(sid, spid, label, openEpoch)
	}

	if pg.OnSessionsChanged != nil {
		pg.OnSessionsChanged(snapshot)
	}
	return entry.session, nil
}

func (pg *ProcessGuard) CloseSession(id string, syncWait bool) *TeardownReport {
	pg.mu.Lock()
	entry, ok := pg.entries[id]
	if !ok {
		pg.mu.Unlock()
		return nil
	}
	delete(pg.entries, id)
	remaining := pg.sortedSessionsLocked()
	if len(remaining) == 0 && len(pg.pendingLaunches) == 0 {
		closedEpoch := pg.lifecycleEpoch
		doneCh := pg.invalidateEpochLocked(false, "", []*trackedEntry{entry})
		pg.mu.Unlock()
		if syncWait {
			<-doneCh
			return pg.reportForEpoch(closedEpoch)
		}
		return nil
	}
	pg.mu.Unlock()

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		logger.Shared.Info(fmt.Sprintf("用户关闭单个受管会话：%s (PID %d)", entry.session.Target.DisplayName(), entry.session.PID))
		pg.reapSingleEntry(entry, false)
		if pg.OnSessionsChanged != nil {
			pg.OnSessionsChanged(remaining)
		}
	}()
	if syncWait {
		<-doneCh
		return &TeardownReport{Epoch: pg.CurrentEpoch(), ProbesDrained: true, ClientsReaped: true}
	}
	return nil
}

// SafeShutdown gracefully terminates ALL managed Claude sessions and closes the gate (NEVER touches Clash).
func (pg *ProcessGuard) SafeShutdown(syncWait bool) *TeardownReport {
	pg.mu.Lock()
	closedEpoch := pg.lifecycleEpoch
	doneCh := pg.invalidateEpochLocked(false, "", nil)
	pg.mu.Unlock()
	if syncWait {
		<-doneCh
		return pg.reportForEpoch(closedEpoch)
	}
	return nil
}

func (pg *ProcessGuard) TriggerWatchdogViolationForTest(reason string, waitForTeardown bool) *TeardownReport {
	pg.mu.Lock()
	closedEpoch := pg.lifecycleEpoch
	if pg.phase == PhaseIdle {
		pg.mu.Unlock()
		return nil
	}
	doneCh := pg.invalidateEpochLocked(true, reason, nil)
	pg.mu.Unlock()
	if waitForTeardown {
		<-doneCh
		return pg.reportForEpoch(closedEpoch)
	}
	return nil
}

func (pg *ProcessGuard) TriggerRemoteProbeNowForTest(done func()) {
	pg.mu.Lock()
	pg.dispatchRemoteProbeLocked(done)
	pg.mu.Unlock()
}

func (pg *ProcessGuard) LatestTeardownReport() *TeardownReport {
	pg.reportMu.Lock()
	defer pg.reportMu.Unlock()
	if pg.latestReport == nil {
		return nil
	}
	cp := *pg.latestReport
	return &cp
}

func (pg *ProcessGuard) reportForEpoch(epoch uint64) *TeardownReport {
	pg.reportMu.Lock()
	defer pg.reportMu.Unlock()
	if r, ok := pg.reportsByEpoch[epoch]; ok {
		return &r
	}
	if pg.latestReport != nil {
		cp := *pg.latestReport
		return &cp
	}
	return nil
}

func (pg *ProcessGuard) invalidateEpochLocked(freezeFirst bool, reason string, extra []*trackedEntry) <-chan struct{} {
	closedEpoch := pg.lifecycleEpoch
	pg.lifecycleEpoch++

	g := pg.activeGate
	if g == nil {
		g = pg.openingGate
	}
	pg.activeGate = nil
	pg.openingGate = nil

	tok := pg.activeToken
	pg.activeToken = nil

	allEntries := make([]*trackedEntry, 0, len(pg.entries)+len(extra))
	for _, e := range pg.entries {
		allEntries = append(allEntries, e)
	}
	allEntries = append(allEntries, extra...)
	pg.entries = make(map[string]*trackedEntry)

	waiters := pg.gateOpenWaiters
	pg.gateOpenWaiters = nil
	cancelErr := errors.New("守护已关闭")
	if reason != "" {
		cancelErr = errors.New(reason)
	}

	pg.stopAllWatchersLocked()
	pg.clearPinnedLocked()
	pg.inFlightFastCheck = false
	pg.inFlightNetworkProbe = false
	pg.phase = PhaseIdle

	// Phase 1 (microsecond, non-blocking): revoke probe token & slam gate shut (TCP RST!)
	var probeCancels []func()
	if tok != nil {
		rawCancels := tok.Revoke()
		for _, c := range rawCancels {
			cc := c
			probeCancels = append(probeCancels, func() { cc() })
		}
	}
	var cutoffHandle *gate.GateCutoffHandle
	if g != nil {
		h := g.InitiateImmediateCutoff(tok != nil)
		cutoffHandle = &h
	}

	doneCh := make(chan struct{})
	isSandbox := pg.SandboxMode
	listenerTimeout := pg.ListenerCancelTimeoutMs
	probeTimeout := pg.ProbeDrainTimeoutMs

	// Unblock any pending launch waiters
	for _, w := range waiters {
		w.ch <- gateOpenResult{err: cancelErr}
	}

	if reason != "" {
		logger.Shared.Error(fmt.Sprintf("守护异常拦截已立即切断门禁（epoch=%d，会话数=%d）｜原因：%s", closedEpoch, len(allEntries), reason))
		if !isSandbox {
			masked := ipmask.MaskPublicIPs(reason)
			go winapi.SendDesktopAlert("Claude护盾 · 异常中断", masked+"（已断开门禁并终止受保护会话）")
		}
		if pg.OnSessionsChanged != nil {
			go pg.OnSessionsChanged(nil)
		}
		if pg.OnWatchdogAlertKilled != nil {
			go pg.OnWatchdogAlertKilled(reason)
		}
	} else {
		if pg.OnSessionsChanged != nil {
			go pg.OnSessionsChanged(nil)
		}
	}

	// Phase 2 (off-lock full reclamation)
	go func() {
		defer close(doneCh)
		start := time.Now()

		// (a) Wait for listener cancelled
		listenerCancelled := true
		if cutoffHandle != nil {
			listenerCancelled = cutoffHandle.WaitForListenerCancelled(listenerTimeout)
		}

		// (b) Cancel & drain all probe requests
		for _, cancelFn := range probeCancels {
			cancelFn()
		}
		probesDrained := true
		if tok != nil {
			probesDrained = tok.WaitUntilDrained(time.Duration(probeTimeout) * time.Millisecond)
		}
		if probesDrained && g != nil && g.ListenPort() > 0 {
			rt.Shared.CompleteProbesDrained(g.ListenPort(), g.OwnerEpoch, g.GateInstanceID)
		}

		// (c) Terminate & reap all managed sessions STRICTLY AFTER gate slam!
		if pg.OnProcessKillStartedHook != nil {
			pg.OnProcessKillStartedHook()
		}
		clientsReaped := true
		hadDesktop := false
		relockDesktop := false
		for _, e := range allEntries {
			if e.session.Target == config.LaunchTargetDesktop {
				hadDesktop = true
			}
			if e.desktopLocked {
				relockDesktop = true
			}
			if !pg.reapSingleEntry(e, freezeFirst) {
				clientsReaped = false
			}
		}
		if !isSandbox && hadDesktop {
			pg.terminateAllDesktopClaudeProcesses(freezeFirst)
		}
		if !isSandbox && relockDesktop {
			_ = lock.SetDesktopLocked(true)
		}

		report := TeardownReport{
			Epoch:             closedEpoch,
			ListenerCancelled: listenerCancelled,
			ProbesDrained:     probesDrained,
			ClientsReaped:     clientsReaped,
			ElapsedMs:         int(time.Since(start).Milliseconds()),
		}
		pg.reportMu.Lock()
		pg.reportsByEpoch[closedEpoch] = report
		cp := report
		pg.latestReport = &cp
		pg.reportMu.Unlock()

		if pg.OnTeardownCompleted != nil {
			pg.OnTeardownCompleted(report)
		}
		if reason != "" {
			logger.Shared.Error(fmt.Sprintf("守护异常拦截完成（回收耗时 %dms，listener=%v probes=%v clients=%v）：%s",
				report.ElapsedMs, listenerCancelled, probesDrained, clientsReaped, reason))
		}
	}()

	return doneCh
}

func (pg *ProcessGuard) reapSingleEntry(e *trackedEntry, freezeFirst bool) bool {
	ok := true
	if e.sandboxOwner != nil {
		ok = e.sandboxOwner.TerminateAndReap(freezeFirst, 1500)
	} else {
		if freezeFirst && e.session.PID > 0 {
			_ = winapi.SuspendProcess(e.session.PID)
		}
		if e.job != nil {
			_ = e.job.Terminate(1)
			_ = e.job.Close()
		}
		if e.session.PID > 0 {
			pg.terminateProcessTree(e.session.PID, freezeFirst)
		}
		if !pg.SandboxMode && e.session.Target == config.LaunchTargetDesktop {
			pg.terminateAllDesktopClaudeProcesses(freezeFirst)
			if e.desktopLocked {
				_ = lock.SetDesktopLocked(true)
			}
		}
	}
	pg.cleanupFiles(e.tempFiles)
	return ok
}

func (pg *ProcessGuard) sortedSessionsLocked() []ManagedSession {
	out := make([]ManagedSession, 0, len(pg.entries))
	for _, e := range pg.entries {
		out = append(out, e.session)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
	return out
}

func (pg *ProcessGuard) clearPinnedLocked() {
	pg.pinnedNode = ""
	pg.pinnedEnv = nil
	pg.activeConfig = nil
}

// --- Windows Desktop & CLI Launching ---

func (pg *ProcessGuard) spawnWindowsDesktopApp(proxyURL string, epoch uint64) (*trackedEntry, error) {
	exePath := lock.PrimaryDesktopExecutable()
	if exePath == "" {
		err := errors.New("未找到已安装的 Claude 桌面端（已检查 %LOCALAPPDATA%\\AnthropicClaude、%LOCALAPPDATA%\\Programs\\Claude 与 WindowsApps）")
		logger.Shared.Error(err.Error())
		return nil, err
	}

	// Clean any unguarded Desktop Claude processes to prevent Electron single-instance escape
	existingPids := pg.findDesktopClaudePIDs()
	if len(existingPids) > 0 {
		logger.Shared.Warn(fmt.Sprintf("启动前检测到已有未受守护的 Claude 桌面端进程 %v，先清理以防 Electron 单实例脱管", existingPids))
		pg.terminateAllDesktopClaudeProcesses(false)
	}

	// Unlock Claude.exe while guarded Desktop session runs (Windows Electron spawns renderers from the same Claude.exe!),
	// and IMMEDIATELY re-lock when the session exits or watchdog terminates it.
	wasLocked := lock.IsDesktopLocked()
	if wasLocked {
		if err := lock.SetDesktopLocked(false); err != nil {
			logger.Shared.Error("瞬时解锁 Claude 桌面端失败：" + err.Error())
			return nil, err
		}
	}

	cmd := exec.Command(exePath, "--proxy-server="+proxyURL, "--proxy-bypass-list=<-loopback>")
	cmd.Env = buildGuardedEnv(proxyURL)

	job, _ := winapi.NewKillOnCloseJob()
	if err := cmd.Start(); err != nil {
		if job != nil {
			_ = job.Close()
		}
		if wasLocked {
			_ = lock.SetDesktopLocked(true)
		}
		logger.Shared.Error("启动 Claude 桌面端失败：" + err.Error())
		return nil, err
	}

	pid := uint32(cmd.Process.Pid)
	if job != nil {
		_ = job.AssignPID(pid)
	}

	// Reap child handle asynchronously so Go doesn't leak process handles
	go func() { _ = cmd.Wait() }()

	sess := ManagedSession{
		ID:        rt.NewID(),
		Target:    config.LaunchTargetDesktop,
		PID:       pid,
		StartedAt: time.Now(),
	}
	logger.Shared.Info(fmt.Sprintf("已通过门禁启动 Claude 桌面端 (PID %d)，代理=%s", pid, proxyURL))
	return &trackedEntry{
		session:       sess,
		job:           job,
		desktopLocked: wasLocked,
	}, nil
}

func (pg *ProcessGuard) spawnWindowsCLITerminal(proxyURL string, cfg config.GuardConfig, epoch uint64) (*trackedEntry, error) {
	claudeBin := lock.PrimaryCLIExecutable()
	if claudeBin == "" {
		if found, err := exec.LookPath("claude.exe"); err == nil {
			claudeBin = found
		} else if found, err := exec.LookPath("claude.cmd"); err == nil {
			claudeBin = found
		} else if found, err := exec.LookPath("claude"); err == nil {
			claudeBin = found
		}
	}
	if claudeBin == "" {
		err := errors.New("未找到 claude 终端命令（已检查 %USERPROFILE%\\.local\\bin\\claude.exe、%APPDATA%\\npm\\claude.cmd 及 PATH）")
		logger.Shared.Error(err.Error())
		return nil, err
	}

	cacheDir := config.CurrentPaths().CachesDir
	_ = os.MkdirAll(cacheDir, 0o700)

	sessionID := rt.NewID()
	scriptPath := filepath.Join(cacheDir, "run-"+sessionID+".ps1")
	pidFilePath := filepath.Join(cacheDir, "pid-"+sessionID+".txt")

	workdir := cfg.CLIWorkingDirectory
	if st, err := os.Stat(workdir); err != nil || !st.IsDir() {
		workdir, _ = os.UserHomeDir()
	}

	psQuote := func(s string) string {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}

	// Launch Claude Code directly inside PowerShell with strictly scrubbed & injected gate proxy env vars
	scriptContent := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.Encoding]::UTF8
foreach ($k in @('NO_PROXY','no_proxy','FTP_PROXY','ftp_proxy','HTTP_PROXY','http_proxy','HTTPS_PROXY','https_proxy','ALL_PROXY','all_proxy')) {
  Remove-Item -Path ("Env:" + $k) -ErrorAction SilentlyContinue
}
$env:HTTP_PROXY = %s
$env:HTTPS_PROXY = %s
$env:ALL_PROXY = %s
$env:http_proxy = %s
$env:https_proxy = %s
$env:all_proxy = %s
$env:NODE_USE_ENV_PROXY = '1'
Set-Location -LiteralPath %s
$host.UI.RawUI.WindowTitle = "Claude Code (AEGIS GATE 127.0.0.1:17897)"
$proc = Start-Process -FilePath %s -NoNewWindow -PassThru
Set-Content -LiteralPath %s -Value $proc.Id -Encoding ASCII
Wait-Process -Id $proc.Id
`, psQuote(proxyURL), psQuote(proxyURL), psQuote(proxyURL), psQuote(proxyURL), psQuote(proxyURL), psQuote(proxyURL),
		psQuote(workdir), psQuote(claudeBin), psQuote(pidFilePath))

	if err := os.WriteFile(scriptPath, []byte(scriptContent), 0o600); err != nil {
		return nil, err
	}

	wasLocked := lock.IsFileLocked(claudeBin)
	if wasLocked {
		if err := lock.SetCLILocked(false, claudeBin); err != nil {
			_ = os.Remove(scriptPath)
			logger.Shared.Error("瞬时解锁终端 claude 失败：" + err.Error())
			return nil, err
		}
	}
	defer func() {
		if wasLocked {
			_ = lock.SetCLILocked(true, claudeBin)
		}
	}()

	termCmd, termLabel := buildTerminalLaunchCommand(cfg.TerminalChoice, workdir, scriptPath)
	if err := termCmd.Start(); err != nil {
		pg.cleanupFiles([]string{scriptPath, pidFilePath})
		logger.Shared.Error("无法打开终端运行 claude：" + err.Error())
		return nil, fmt.Errorf("无法打开 %s 运行 claude：%w", termLabel, err)
	}
	go func() { _ = termCmd.Wait() }()

	// Wait up to 6s for the spawned claude.exe PID to be recorded
	var acquiredPID uint32
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(pidFilePath); err == nil {
			if p, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32); err == nil && p > 0 {
				acquiredPID = uint32(p)
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if acquiredPID == 0 {
		pg.cleanupFiles([]string{scriptPath, pidFilePath})
		err := errors.New("终端已打开，但超时未能获取到 claude 子进程 PID")
		logger.Shared.Error(err.Error())
		return nil, err
	}

	job, _ := winapi.NewKillOnCloseJob()
	if job != nil {
		_ = job.AssignPID(acquiredPID)
	}

	sess := ManagedSession{
		ID:        sessionID,
		Target:    config.LaunchTargetCLI,
		PID:       acquiredPID,
		StartedAt: time.Now(),
		Workdir:   workdir,
	}
	logger.Shared.Info(fmt.Sprintf("已通过 %s 启动 Claude Code (PID %d)，目录=%s，代理=%s", termLabel, acquiredPID, workdir, proxyURL))
	return &trackedEntry{
		session:   sess,
		job:       job,
		tempFiles: []string{scriptPath, pidFilePath},
	}, nil
}

func buildTerminalLaunchCommand(choice config.TerminalChoice, workdir, psScript string) (*exec.Cmd, string) {
	psExe := "powershell.exe"
	if pwshPath, err := exec.LookPath("pwsh.exe"); err == nil {
		psExe = pwshPath
	}

	hasWT := false
	if _, err := exec.LookPath("wt.exe"); err == nil {
		hasWT = true
	}

	switch choice {
	case config.TerminalWT:
		if hasWT {
			return exec.Command("wt.exe", "-d", workdir, psExe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", psScript), "Windows Terminal"
		}
	case config.TerminalPwsh:
		if pwshPath, err := exec.LookPath("pwsh.exe"); err == nil {
			return exec.Command("cmd.exe", "/c", "start", "", pwshPath, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", psScript), "PowerShell 7"
		}
	case config.TerminalPowerShell:
		return exec.Command("cmd.exe", "/c", "start", "", "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", psScript), "Windows PowerShell"
	case config.TerminalCMD:
		return exec.Command("cmd.exe", "/c", "start", "Claude Code", "cmd.exe", "/k", fmt.Sprintf(`powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%s"`, psScript)), "CMD"
	default:
		if hasWT {
			return exec.Command("wt.exe", "-d", workdir, psExe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", psScript), "Windows Terminal"
		}
	}
	return exec.Command("cmd.exe", "/c", "start", "", psExe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", psScript), "PowerShell"
}

func buildGuardedEnv(proxyURL string) []string {
	scrub := map[string]bool{
		"NO_PROXY": true, "FTP_PROXY": true, "HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true,
	}
	var env []string
	for _, kv := range os.Environ() {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		if scrub[strings.ToUpper(kv[:idx])] {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"HTTP_PROXY="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"ALL_PROXY="+proxyURL,
		"http_proxy="+proxyURL,
		"https_proxy="+proxyURL,
		"all_proxy="+proxyURL,
		"NODE_USE_ENV_PROXY=1",
	)
	return env
}

func (pg *ProcessGuard) monitorLiveSessionExit(sessionID string, pid uint32, label string, epoch uint64) {
	pg.mu.Lock()
	stopCh := pg.watcherStopCh
	pg.mu.Unlock()
	if stopCh == nil {
		return
	}
	exited := winapi.WaitProcessExit(pid, stopCh)
	if exited {
		pg.handleSessionExitedNaturally(sessionID, pid, label, epoch)
	}
}

func (pg *ProcessGuard) handleSessionExitedNaturally(sessionID string, pid uint32, label string, epoch uint64) {
	pg.mu.Lock()
	if pg.lifecycleEpoch != epoch || pg.phase != PhaseActive {
		pg.mu.Unlock()
		return
	}
	removed, ok := pg.entries[sessionID]
	if !ok {
		pg.mu.Unlock()
		return
	}
	delete(pg.entries, sessionID)
	remaining := pg.sortedSessionsLocked()
	if len(remaining) == 0 && len(pg.pendingLaunches) == 0 {
		logger.Shared.Info(fmt.Sprintf("检测到 %s (PID %d) 已自行退出，无剩余受管会话与在途启动，已关闭门禁并结束守护", label, pid))
		pg.invalidateEpochLocked(false, "", []*trackedEntry{removed})
		pg.mu.Unlock()
		return
	}
	pg.mu.Unlock()

	if removed.job != nil {
		_ = removed.job.Close()
	}
	if !pg.SandboxMode && removed.desktopLocked {
		_ = lock.SetDesktopLocked(true)
	}
	pg.cleanupFiles(removed.tempFiles)
	logger.Shared.Info(fmt.Sprintf("检测到 %s (PID %d) 已自行退出，继续守护其余 %d 个会话", label, pid, len(remaining)))
	if pg.OnSessionsChanged != nil {
		pg.OnSessionsChanged(remaining)
	}
}

// --- 5-Layer Real-Time Watchdog ---

func (pg *ProcessGuard) startAllWatchersLocked(cfg config.GuardConfig, env clash.Environment, epoch uint64) {
	stopCh := make(chan struct{})
	pg.watcherStopCh = stopCh

	if !pg.SandboxMode {
		// Layer 1: Instant WinINet Registry Proxy Change Watcher
		go winapi.WatchSystemProxyRegistry(stopCh, func() {
			pg.onSystemProxyChanged(epoch)
		})

		// Layer 2: Instant Clash Core Process Exit Wait (WaitForSingleObject)
		if env.CorePID > 0 {
			corePID := env.CorePID
			go func() {
				if winapi.WaitProcessExit(corePID, stopCh) {
					pg.triggerViolationForEpoch(epoch, fmt.Sprintf("Clash 核心进程 (PID %d) 已退出（系统句柄事件触发）", corePID))
				}
			}()
		}

		// Layer 3: Clash profiles.yaml / profile.yaml modification watcher
		profileFile := filepath.Join(env.ConfigDir, "profiles.yaml")
		if env.ClientType == clash.ClientMihomoParty {
			profileFile = filepath.Join(env.ConfigDir, "profile.yaml")
		}
		go pg.watchProfileFileLoop(profileFile, epoch, stopCh)
	}

	// Layer 4: 250ms zero-subprocess local watchdog with 1500ms epoch-bound stale anchor
	fastInterval := pg.FastWatchdogIntervalMs
	if fastInterval < 25 {
		fastInterval = 25
	}
	go func() {
		ticker := time.NewTicker(time.Duration(fastInterval) * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				pg.onFastWatchdogTick(epoch)
			}
		}
	}()

	// Layer 5: 15s same-path exit IP probe THROUGH the active local gate proxy
	probeSec := pg.NetworkProbeIntervalSec
	if probeSec < 1 {
		probeSec = 1
	}
	go func() {
		ticker := time.NewTicker(time.Duration(probeSec) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				pg.mu.Lock()
				pg.dispatchRemoteProbeLocked(nil)
				pg.mu.Unlock()
			}
		}
	}()
}

func (pg *ProcessGuard) stopAllWatchersLocked() {
	if pg.watcherStopCh != nil {
		close(pg.watcherStopCh)
		pg.watcherStopCh = nil
	}
}

func (pg *ProcessGuard) triggerViolationForEpoch(epoch uint64, reason string) {
	pg.mu.Lock()
	defer pg.mu.Unlock()
	if pg.lifecycleEpoch != epoch || pg.phase != PhaseActive {
		return
	}
	if len(pg.entries) == 0 && len(pg.pendingLaunches) == 0 {
		return
	}
	pg.invalidateEpochLocked(true, reason, nil)
}

func (pg *ProcessGuard) onSystemProxyChanged(epoch uint64) {
	pg.mu.Lock()
	if pg.lifecycleEpoch != epoch || pg.phase != PhaseActive || pg.activeConfig == nil || pg.pinnedEnv == nil {
		pg.mu.Unlock()
		return
	}
	cfg := *pg.activeConfig
	expectedNode := pg.pinnedNode
	deps := pg.Dependencies
	pg.mu.Unlock()

	if ok, reason := check.RunFastLocalWatchdog(cfg, expectedNode, clash.TestOverrides{}, deps); !ok {
		pg.triggerViolationForEpoch(epoch, reason+"（注册表系统代理事件触发）")
	}
}

func (pg *ProcessGuard) watchProfileFileLoop(path string, epoch uint64, stopCh <-chan struct{}) {
	if path == "" {
		return
	}
	var lastMod time.Time
	var lastSize int64
	if st, err := os.Stat(path); err == nil {
		lastMod = st.ModTime()
		lastSize = st.Size()
	}
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			st, err := os.Stat(path)
			if err != nil {
				continue
			}
			if !st.ModTime().Equal(lastMod) || st.Size() != lastSize {
				lastMod = st.ModTime()
				lastSize = st.Size()
				pg.mu.Lock()
				if pg.lifecycleEpoch != epoch || pg.phase != PhaseActive || pg.activeConfig == nil {
					pg.mu.Unlock()
					return
				}
				cfg := *pg.activeConfig
				expectedNode := pg.pinnedNode
				deps := pg.Dependencies
				pg.mu.Unlock()
				if ok, reason := check.RunFastLocalWatchdog(cfg, expectedNode, clash.TestOverrides{}, deps); !ok {
					pg.triggerViolationForEpoch(epoch, reason+"（订阅文件变更触发）")
					return
				}
			}
		}
	}
}

func (pg *ProcessGuard) onFastWatchdogTick(expectedEpoch uint64) {
	pg.mu.Lock()
	if pg.lifecycleEpoch != expectedEpoch || pg.phase != PhaseActive ||
		(len(pg.entries) == 0 && len(pg.pendingLaunches) == 0) ||
		pg.activeConfig == nil || pg.pinnedEnv == nil {
		pg.mu.Unlock()
		return
	}

	// CRITICAL ORDERING: Check epoch-bound stale budget BEFORE inFlightFastCheck!
	staleThreshold := time.Duration(max(100, pg.StaleThresholdMs)) * time.Millisecond
	if time.Since(pg.activeEpochLastOK) > staleThreshold {
		pg.invalidateEpochLocked(true, fmt.Sprintf("本地快速守护连续失联超过 %dms，按 fail-closed 立即断流", pg.StaleThresholdMs), nil)
		pg.mu.Unlock()
		return
	}
	if pg.inFlightFastCheck {
		pg.mu.Unlock()
		return
	}
	pg.inFlightFastCheck = true
	curCfg := *pg.activeConfig
	curEnv := *pg.pinnedEnv
	expectedNode := pg.pinnedNode
	budgetMs := pg.FastCheckBudgetMs
	deps := pg.Dependencies
	pg.mu.Unlock()

	go func() {
		deadline := rt.NewMonotonicDeadline(budgetMs)
		violation := pg.RunZeroSubprocessFastCheck(curCfg, curEnv, expectedNode, deadline, deps)

		pg.mu.Lock()
		defer pg.mu.Unlock()
		if pg.lifecycleEpoch != expectedEpoch || pg.phase != PhaseActive {
			return
		}
		pg.inFlightFastCheck = false
		if violation != "" {
			pg.invalidateEpochLocked(true, violation, nil)
		} else {
			pg.activeEpochLastOK = time.Now()
		}
	}()
}

// RunZeroSubprocessFastCheck builds a brand-new freshEnv on every tick with ZERO stale mode/node carry-over.
func (pg *ProcessGuard) RunZeroSubprocessFastCheck(
	cfg config.GuardConfig,
	env clash.Environment,
	expectedNode string,
	deadline *rt.MonotonicDeadline,
	deps check.Dependencies,
) string {
	if deadline == nil {
		deadline = rt.NewMonotonicDeadline(pg.FastCheckBudgetMs)
	}
	if env.CorePID > 0 && !deps.IsPIDAlive(env.CorePID) {
		return fmt.Sprintf("Clash 核心进程 (PID %d) 已停止", env.CorePID)
	}
	if cfg.RequireFirewall && deps.InspectFirewall != nil {
		fw, err := deps.InspectFirewall()
		if err != nil {
			return "无法验证 Windows 防火墙状态（fail-closed）"
		}
		if ok, _, detail := firewall.IsHealthy(fw); !ok {
			return "Windows 防火墙零直连规则异常：" + detail
		}
	}
	if !deps.IsTCPPortOpen("127.0.0.1", env.ProxyPort, deadline) {
		return fmt.Sprintf("Clash 代理端口 127.0.0.1:%d 已关闭或超时", env.ProxyPort)
	}
	if env.Controller.Kind == rt.ControllerNone {
		return "Clash 外部控制器未就绪，无法核验路由与节点"
	}

	freshEnv := clash.NewEnvironment()
	freshEnv.ClientType = env.ClientType
	freshEnv.ConfigDir = env.ConfigDir
	freshEnv.ProxyPort = env.ProxyPort
	freshEnv.Controller = env.Controller
	freshEnv.ControllerVerifiedLocal = env.ControllerVerifiedLocal
	freshEnv.UnsafeEndpointReason = env.UnsafeEndpointReason
	freshEnv.CoreRunning = true
	freshEnv.CorePID = env.CorePID
	freshEnv.SubscriptionProxyNames = env.SubscriptionProxyNames

	// 1) Fetch /configs within shared MonotonicDeadline
	cfgData, err := deps.FastQueryController(freshEnv.Controller, "/configs", deadline)
	if err != nil {
		return "读取 Clash /configs 超时或失败（fail-closed，禁止沿用旧状态）"
	}
	var cfgJSON map[string]any
	if json.Unmarshal(cfgData, &cfgJSON) != nil {
		return "解析 Clash /configs 失败（fail-closed）"
	}
	mode, _ := cfgJSON["mode"].(string)
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		return "Clash /configs 未返回有效 mode（mode == nil），禁止放行"
	}
	freshEnv.Mode = mode

	tunOn := false
	if tunObj, ok := cfgJSON["tun"].(map[string]any); ok {
		tunOn, _ = tunObj["enable"].(bool)
	}
	freshEnv.TUNEnabled = tunOn
	if !tunOn {
		proxyInfo, err := deps.ReadSystemProxy()
		if err != nil || !proxyInfo.Enabled ||
			proxyInfo.HTTPHost != "127.0.0.1" || proxyInfo.HTTPSHost != "127.0.0.1" ||
			proxyInfo.HTTPPort != freshEnv.ProxyPort || proxyInfo.HTTPSPort != freshEnv.ProxyPort {
			return "检测到系统代理与 TUN 均已关闭，已立即断流并终止受保护会话"
		}
	}

	// 2) Resolve /proxies (+ /rules in rule mode) sharing the EXACT SAME MonotonicDeadline
	clash.ResolveEffectiveRoute(&freshEnv, nil, nil, deps.FastQueryController, deadline)

	// 3) Unified route & node evaluation
	ok, leaf, reason := check.EvaluateBusinessRoute(freshEnv, cfg)
	if !ok {
		return reason
	}
	if expectedNode != "" && leaf != expectedNode {
		return fmt.Sprintf("检测到 Clash 命中节点已从「%s」切换为「%s」", expectedNode, leaf)
	}
	return ""
}

func (pg *ProcessGuard) dispatchRemoteProbeLocked(completion func()) {
	if pg.phase != PhaseActive || (len(pg.entries) == 0 && len(pg.pendingLaunches) == 0) ||
		pg.activeConfig == nil || pg.activeGate == nil || pg.activeToken == nil {
		if completion != nil {
			go completion()
		}
		return
	}
	if pg.inFlightNetworkProbe {
		if completion != nil {
			go completion()
		}
		return
	}
	pg.inFlightNetworkProbe = true
	probeEpoch := pg.lifecycleEpoch
	curCfg := *pg.activeConfig
	expectedNode := pg.pinnedNode
	g := pg.activeGate
	tok := pg.activeToken
	gatePort := int(g.ListenPort())
	deps := pg.Dependencies
	beforeLock := pg.ProbeBeforeLockBarrier
	betweenRetry := pg.ProbeBetweenRetryBarrier
	skipLocal := pg.TestBypassFastCheckInRemote

	go func() {
		defer func() {
			if completion != nil {
				completion()
			}
		}()
		ok, ip, reason := check.RunWatchdogProbe(
			curCfg, expectedNode, gatePort, clash.TestOverrides{},
			tok, g, deps, beforeLock, betweenRetry, skipLocal,
		)

		pg.mu.Lock()
		if pg.lifecycleEpoch != probeEpoch || pg.phase != PhaseActive {
			pg.mu.Unlock()
			return
		}
		pg.inFlightNetworkProbe = false
		if ok {
			if ip == "" {
				ip = curCfg.ExpectedIP
			}
			cnt := len(pg.entries)
			pg.mu.Unlock()
			logger.Shared.Info(fmt.Sprintf("守护 15s 同链路复查正常 | 会话数=%d 门禁=127.0.0.1:%d 出口=%s", cnt, gatePort, ip))
			if pg.OnWatchdogCheckPassed != nil {
				pg.OnWatchdogCheckPassed(time.Now(), ip)
			}
			return
		}
		if !tok.IsRevoked() {
			if reason == "" {
				reason = "运行期间网络环境异常"
			}
			pg.invalidateEpochLocked(true, reason, nil)
		}
		pg.mu.Unlock()
	}()
}

// --- Process Tree Helpers ---

func (pg *ProcessGuard) findDesktopClaudePIDs() []uint32 {
	if pg.SandboxMode {
		return nil
	}
	procs, err := winapi.ListProcesses()
	if err != nil {
		return nil
	}
	myPID := uint32(os.Getpid())
	var out []uint32
	for _, p := range procs {
		if p.PID == myPID {
			continue
		}
		lowerName := strings.ToLower(p.ExeName)
		lowerFull := strings.ToLower(p.FullPath)
		if lowerName == "claude.exe" && !strings.Contains(lowerFull, "claude-airlock") && !strings.Contains(lowerFull, "claudeairlock") {
			if strings.Contains(lowerFull, "anthropicclaude") || strings.Contains(lowerFull, `\claude\claude.exe`) || strings.Contains(lowerFull, "windowsapps") {
				out = append(out, p.PID)
			}
		}
	}
	return out
}

func (pg *ProcessGuard) terminateAllDesktopClaudeProcesses(freezeFirst bool) {
	if pg.SandboxMode {
		return
	}
	pids := pg.findDesktopClaudePIDs()
	if len(pids) == 0 {
		return
	}
	if freezeFirst {
		for _, pid := range pids {
			_ = winapi.SuspendProcess(pid)
		}
	}
	for _, pid := range pids {
		_ = winapi.TerminateProcess(pid, 1)
	}
}

func (pg *ProcessGuard) terminateProcessTree(rootPID uint32, freezeFirst bool) {
	myPID := uint32(os.Getpid())
	if rootPID == 0 || rootPID == myPID {
		return
	}
	if freezeFirst {
		_ = winapi.SuspendProcess(rootPID)
	}
	procs, err := winapi.ListProcesses()
	childrenMap := make(map[uint32][]uint32)
	if err == nil {
		for _, p := range procs {
			childrenMap[p.ParentPID] = append(childrenMap[p.ParentPID], p.PID)
		}
	}
	var targets []uint32
	stack := []uint32{rootPID}
	seen := map[uint32]bool{rootPID: true}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		targets = append(targets, cur)
		for _, child := range childrenMap[cur] {
			if !seen[child] {
				seen[child] = true
				stack = append(stack, child)
			}
		}
	}
	if freezeFirst {
		for i := len(targets) - 1; i >= 0; i-- {
			if targets[i] != myPID {
				_ = winapi.SuspendProcess(targets[i])
			}
		}
	}
	for i := len(targets) - 1; i >= 0; i-- {
		if targets[i] != myPID {
			_ = winapi.TerminateProcess(targets[i], 1)
		}
	}
}

func (pg *ProcessGuard) cleanupFiles(files []string) {
	for _, f := range files {
		_ = os.Remove(f)
	}
}
