package gate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/logger"
	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
)

type GateCutoffHandle struct {
	Port           uint16
	OwnerEpoch     uint64
	GateInstanceID string
	waitFn         func(timeoutMs int) bool
}

func (h GateCutoffHandle) WaitForListenerCancelled(timeoutMs int) bool {
	if h.waitFn == nil {
		return true
	}
	return h.waitFn(timeoutMs)
}

type connPair struct {
	client   net.Conn
	upstream net.Conn
}

// LocalGateProxy is a per-epoch exclusive loopback TCP proxy on 127.0.0.1:17897.
// Claude ONLY connects to this gate; never directly to Clash.
// On anomaly, InitiateImmediateCutoff immediately halts acceptance, sends TCP RST (SO_LINGER=0)
// on every active pair, closes the listener, and completes the ownership-verified PortReleaseLease.
type LocalGateProxy struct {
	OwnerEpoch     uint64
	GateInstanceID string

	mu                      sync.Mutex
	listenPort              uint16
	upstreamPort            uint16
	listener                net.Listener
	armedButNotCommitted    bool
	committedAndActive      bool
	isCancelled             bool
	cutoffInitiated         bool
	listenerStarted         bool
	listenerCancelledDone   bool
	listenerCancelledCh     chan struct{}
	activePairs             map[string]connPair
	handleIncomingDeniedCnt int

	// Optional deterministic test hooks (nil in production)
	OnBeforeBindBarrier            func()
	OnBeforeReadyCommitBarrier     func()
	OnSlamShutHook                 func()
	TestSuppressListenerCancel     bool
	TestHoldListenerCancelCh       chan struct{}
}

func NewLocalGateProxy(listenPort uint16, ownerEpoch uint64) *LocalGateProxy {
	return &LocalGateProxy{
		OwnerEpoch:          ownerEpoch,
		GateInstanceID:      rt.NewID(),
		listenPort:          listenPort,
		listenerCancelledCh: make(chan struct{}),
		activePairs:         make(map[string]connPair),
	}
}

func (g *LocalGateProxy) ListenPort() uint16 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.listenPort
}

func (g *LocalGateProxy) ProxyURL() string {
	return fmt.Sprintf("http://127.0.0.1:%d", g.ListenPort())
}

func (g *LocalGateProxy) IsOpen() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.committedAndActive && !g.isCancelled
}

func (g *LocalGateProxy) HandleIncomingDeniedCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.handleIncomingDeniedCnt
}

func (g *LocalGateProxy) IsCommittedAndActive(expectedEpoch uint64, expectedInstanceID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.OwnerEpoch == expectedEpoch &&
		g.GateInstanceID == expectedInstanceID &&
		g.committedAndActive &&
		!g.isCancelled
}

func (g *LocalGateProxy) CommitAcceptance(expectedEpoch uint64) bool {
	g.mu.Lock()
	if g.OwnerEpoch != expectedEpoch || !g.armedButNotCommitted || g.committedAndActive || g.isCancelled || g.listenPort == 0 {
		g.mu.Unlock()
		return false
	}
	port := g.listenPort
	upstream := g.upstreamPort
	published := rt.Shared.PublishGateListener(port, g.OwnerEpoch, g.GateInstanceID)
	if !published {
		g.mu.Unlock()
		return false
	}
	g.armedButNotCommitted = false
	g.committedAndActive = true
	g.mu.Unlock()

	logger.Shared.Info(fmt.Sprintf("本地门禁中继已提交开启（epoch=%d）：127.0.0.1:%d -> 127.0.0.1:%d", g.OwnerEpoch, port, upstream))
	return true
}

func (g *LocalGateProxy) OpenGate(upstreamPort int, autoCommit bool) error {
	g.mu.Lock()
	port := g.listenPort
	g.mu.Unlock()

	if port == 0 || upstreamPort <= 0 || upstreamPort > 65535 {
		return errors.New("无效的代理端口")
	}
	if err := rt.Shared.ValidateConnect("127.0.0.1", upstreamPort, rt.ProtoTCP, rt.TargetGateUpstream); err != nil {
		return err
	}
	if err := rt.Shared.AcquireOneTimeGateBind(port, g.OwnerEpoch, g.GateInstanceID); err != nil {
		return err
	}

	if g.OnBeforeBindBarrier != nil {
		g.OnBeforeBindBarrier()
	}

	g.mu.Lock()
	if g.isCancelled {
		g.mu.Unlock()
		rt.Shared.ReleaseUnusedPendingBind(port, g.OwnerEpoch, g.GateInstanceID)
		return errors.New("门禁在绑定前已被取消")
	}
	g.upstreamPort = uint16(upstreamPort)
	g.mu.Unlock()

	return g.startListener(port, false, autoCommit)
}

func (g *LocalGateProxy) OpenEphemeralGate(upstreamPort int, autoCommit bool) (uint16, error) {
	if upstreamPort <= 0 || upstreamPort > 65535 {
		return 0, errors.New("无效的上游代理端口")
	}
	if err := rt.Shared.ValidateConnect("127.0.0.1", upstreamPort, rt.ProtoTCP, rt.TargetGateUpstream); err != nil {
		return 0, err
	}
	if g.OnBeforeBindBarrier != nil {
		g.OnBeforeBindBarrier()
	}
	g.mu.Lock()
	if g.isCancelled {
		g.mu.Unlock()
		return 0, errors.New("临时门禁在绑定前已被取消")
	}
	g.upstreamPort = uint16(upstreamPort)
	g.listenPort = 0
	g.mu.Unlock()

	if err := g.startListener(0, true, autoCommit); err != nil {
		return 0, err
	}
	return g.ListenPort(), nil
}

func (g *LocalGateProxy) startListener(port uint16, isEphemeral bool, autoCommit bool) error {
	lc := net.ListenConfig{
		Control: applyExclusiveBindControl,
	}
	ln, err := lc.Listen(context.Background(), "tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		if !isEphemeral && port > 0 {
			rt.Shared.ReleaseUnusedPendingBind(port, g.OwnerEpoch, g.GateInstanceID)
		}
		return fmt.Errorf("无法独占监听本地门禁端口 127.0.0.1:%d（请确认无重复实例占用）：%w", port, err)
	}

	assignedPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	if isEphemeral {
		if err := rt.Shared.AcquireOneTimeGateBind(assignedPort, g.OwnerEpoch, g.GateInstanceID); err != nil {
			_ = ln.Close()
			return err
		}
	}

	if g.OnBeforeReadyCommitBarrier != nil {
		g.OnBeforeReadyCommitBarrier()
	}

	g.mu.Lock()
	if g.isCancelled {
		g.mu.Unlock()
		_ = ln.Close()
		rt.Shared.ReleaseUnusedPendingBind(assignedPort, g.OwnerEpoch, g.GateInstanceID)
		return errors.New("门禁在就绪提交前已被取消")
	}
	g.listenPort = assignedPort
	g.listener = ln
	g.listenerStarted = true
	g.armedButNotCommitted = true
	g.mu.Unlock()

	go g.acceptLoop(ln)

	if autoCommit {
		if !g.CommitAcceptance(g.OwnerEpoch) {
			h := g.InitiateImmediateCutoff(false)
			_ = h.WaitForListenerCancelled(1000)
			return errors.New("门禁提交阶段代次已失效")
		}
	}
	return nil
}

func (g *LocalGateProxy) acceptLoop(ln net.Listener) {
	defer func() {
		g.finalizeListenerCancelled()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go g.handleIncoming(conn)
	}
}

func (g *LocalGateProxy) finalizeListenerCancelled() {
	if g.TestSuppressListenerCancel {
		return
	}
	if g.TestHoldListenerCancelCh != nil {
		<-g.TestHoldListenerCancelCh
	}
	g.mu.Lock()
	if g.listenerCancelledDone {
		g.mu.Unlock()
		return
	}
	g.listenerCancelledDone = true
	g.armedButNotCommitted = false
	g.committedAndActive = false
	port := g.listenPort
	close(g.listenerCancelledCh)
	g.mu.Unlock()

	if port > 0 {
		rt.Shared.CompleteListenerRelease(port, g.OwnerEpoch, g.GateInstanceID)
	}
}

// InitiateImmediateCutoff performs non-blocking microsecond Phase 1 cutoff:
// revokes acceptance, sends immediate TCP RST (SO_LINGER=0) to every active pair,
// closes the listener, and registers the PortReleaseLease.
func (g *LocalGateProxy) InitiateImmediateCutoff(waitForProbes bool) GateCutoffHandle {
	g.mu.Lock()
	firstCutoff := !g.cutoffInitiated
	g.cutoffInitiated = true
	wasOpen := g.committedAndActive || g.armedButNotCommitted
	g.isCancelled = true
	g.committedAndActive = false
	g.armedButNotCommitted = false
	port := g.listenPort
	alreadyCancelled := g.listenerCancelledDone || !g.listenerStarted
	oldListener := g.listener
	g.listener = nil
	pairs := make([]connPair, 0, len(g.activePairs))
	for _, p := range g.activePairs {
		pairs = append(pairs, p)
	}
	g.activePairs = make(map[string]connPair)
	cancelCh := g.listenerCancelledCh
	g.mu.Unlock()

	if firstCutoff && port > 0 {
		rt.Shared.RegisterPortReleaseLease(port, g.OwnerEpoch, g.GateInstanceID, alreadyCancelled, !waitForProbes)
	}

	// 1. Force instant TCP RST (SO_LINGER {1, 0}) on all active streams
	for _, pair := range pairs {
		forceResetConn(pair.client)
		forceResetConn(pair.upstream)
	}

	// 2. Close listener immediately so new connections get ECONNREFUSED
	if oldListener != nil {
		_ = oldListener.Close()
	}

	if firstCutoff && g.OnSlamShutHook != nil {
		g.OnSlamShutHook()
	}

	if wasOpen || len(pairs) > 0 {
		logger.Shared.Info(fmt.Sprintf("本地门禁中继已立即切断（epoch=%d，已强制 TCP RST 断开 %d 条活跃连接）", g.OwnerEpoch, len(pairs)))
	}

	return GateCutoffHandle{
		Port:           port,
		OwnerEpoch:     g.OwnerEpoch,
		GateInstanceID: g.GateInstanceID,
		waitFn: func(timeoutMs int) bool {
			if alreadyCancelled {
				return true
			}
			if timeoutMs <= 0 {
				timeoutMs = 1000
			}
			select {
			case <-cancelCh:
				return true
			case <-time.After(time.Duration(timeoutMs) * time.Millisecond):
				g.mu.Lock()
				done := g.listenerCancelledDone
				g.mu.Unlock()
				return done
			}
		},
	}
}

func (g *LocalGateProxy) handleIncoming(client net.Conn) {
	g.mu.Lock()
	open := g.committedAndActive && !g.isCancelled
	upPort := g.upstreamPort
	g.mu.Unlock()

	if !open || upPort == 0 {
		forceResetConn(client)
		return
	}

	// Layer 2 upstream authorization right before dialing upstream
	if err := rt.Shared.ValidateConnect("127.0.0.1", int(upPort), rt.ProtoTCP, rt.TargetGateUpstream); err != nil {
		g.mu.Lock()
		g.handleIncomingDeniedCnt++
		g.mu.Unlock()
		forceResetConn(client)
		return
	}

	upstream, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", upPort), 5*time.Second)
	if err != nil {
		forceResetConn(client)
		return
	}

	pairID := rt.NewID()
	g.mu.Lock()
	if !g.committedAndActive || g.isCancelled {
		g.mu.Unlock()
		forceResetConn(client)
		forceResetConn(upstream)
		return
	}
	g.activePairs[pairID] = connPair{client: client, upstream: upstream}
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		delete(g.activePairs, pairID)
		g.mu.Unlock()
		_ = client.Close()
		_ = upstream.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	pump := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			if !g.IsOpen() {
				forceResetConn(dst)
				forceResetConn(src)
				return
			}
			n, rerr := src.Read(buf)
			if n > 0 {
				if !g.IsOpen() {
					forceResetConn(dst)
					forceResetConn(src)
					return
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					forceResetConn(dst)
				} else if tc, ok := dst.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				return
			}
		}
	}
	go pump(upstream, client)
	go pump(client, upstream)
	wg.Wait()
}

func forceResetConn(c net.Conn) {
	if c == nil {
		return
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0) // Forces immediate TCP RST on Close()
	}
	_ = c.Close()
}
