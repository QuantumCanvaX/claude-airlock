package runtime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// DefaultGatePort is the exclusive loopback proxy port (127.0.0.1:17897) used in production.
const DefaultGatePort uint16 = 17897

// NetworkAccessPolicy enforces three-layer isolation across live, read-only audit, and loopback tests.
type NetworkAccessPolicy int

const (
	PolicyLive NetworkAccessPolicy = iota
	PolicyLocalMetadataOnly
	PolicyStrictLoopbackAllowlist
)

func (p NetworkAccessPolicy) String() string {
	switch p {
	case PolicyLive:
		return "live"
	case PolicyLocalMetadataOnly:
		return "localMetadataOnly"
	case PolicyStrictLoopbackAllowlist:
		return "strictLoopbackAllowlist"
	default:
		return "unknown"
	}
}

type TransportProto string

const (
	ProtoTCP  TransportProto = "tcp"
	ProtoUDP  TransportProto = "udp"
	ProtoPipe TransportProto = "pipe"
	ProtoUnix TransportProto = "unix"
)

type ConnectTargetKind int

const (
	TargetMockTestServer ConnectTargetKind = iota
	TargetGateListener
	TargetGateUpstream
	TargetController
	TargetDNSServer
)

type AuthorizedEndpoint struct {
	Host  string
	Port  int
	Proto TransportProto
}

type ControllerEndpointKind int

const (
	ControllerNone ControllerEndpointKind = iota
	ControllerNamedPipe
	ControllerUnixSocket
	ControllerTCP
)

type ControllerEndpoint struct {
	Kind   ControllerEndpointKind
	Path   string // Windows Named Pipe (\\.\pipe\...) or Unix socket path
	Host   string
	Port   int
	Secret string
}

func (c ControllerEndpoint) DisplayDescription() string {
	switch c.Kind {
	case ControllerNamedPipe:
		return "pipe:" + c.Path
	case ControllerUnixSocket:
		return "unix:" + c.Path
	case ControllerTCP:
		return fmt.Sprintf("%s:%d", c.Host, c.Port)
	default:
		return "未检测到"
	}
}

func (c ControllerEndpoint) Key() string {
	switch c.Kind {
	case ControllerNamedPipe:
		return "pipe:" + c.Path
	case ControllerUnixSocket:
		return "unix:" + c.Path
	case ControllerTCP:
		return fmt.Sprintf("tcp:%s:%d", c.Host, c.Port)
	default:
		return "none"
	}
}

type PortReleaseLease struct {
	Port             uint16
	OwnerEpoch       uint64
	GateInstanceID   string
	ListenerReleased bool
	ProbesDrained    bool
}

func (l PortReleaseLease) IsFullyReleased() bool {
	return l.ListenerReleased && l.ProbesDrained
}

type gateBindOwner struct {
	ownerEpoch     uint64
	gateInstanceID string
}

// GuardRuntime coordinates global network isolation, exclusive port leases, and resource tracking.
type GuardRuntime struct {
	mu                   sync.Mutex
	policy               NetworkAccessPolicy
	publishedMockTargets map[AuthorizedEndpoint]struct{}
	publishedControllers map[string]struct{}
	pendingGateBinds     map[uint16]gateBindOwner
	publishedGateListen  map[uint16]gateBindOwner
	portReleaseLeases    map[uint16]PortReleaseLease
	registeredTempDirs   map[string]struct{}
	registeredChildren   map[string]struct{}
}

var Shared = NewGuardRuntime()

func NewGuardRuntime() *GuardRuntime {
	return &GuardRuntime{
		policy:               PolicyLive,
		publishedMockTargets: make(map[AuthorizedEndpoint]struct{}),
		publishedControllers: make(map[string]struct{}),
		pendingGateBinds:     make(map[uint16]gateBindOwner),
		publishedGateListen:  make(map[uint16]gateBindOwner),
		portReleaseLeases:    make(map[uint16]PortReleaseLease),
		registeredTempDirs:   make(map[string]struct{}),
		registeredChildren:   make(map[string]struct{}),
	}
}

func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (r *GuardRuntime) Policy() NetworkAccessPolicy {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.policy
}

func (r *GuardRuntime) SetPolicy(p NetworkAccessPolicy) {
	r.mu.Lock()
	r.policy = p
	r.mu.Unlock()
}

func (r *GuardRuntime) ResetForTesting(policy NetworkAccessPolicy) {
	r.mu.Lock()
	r.policy = policy
	r.publishedMockTargets = make(map[AuthorizedEndpoint]struct{})
	r.publishedControllers = make(map[string]struct{})
	r.pendingGateBinds = make(map[uint16]gateBindOwner)
	r.publishedGateListen = make(map[uint16]gateBindOwner)
	r.portReleaseLeases = make(map[uint16]PortReleaseLease)
	r.mu.Unlock()
}

func (r *GuardRuntime) PublishConnectTarget(host string, port int, proto TransportProto) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.policy == PolicyLocalMetadataOnly {
		return false
	}
	if r.policy == PolicyStrictLoopbackAllowlist {
		if host != "127.0.0.1" || port <= 0 || port == int(DefaultGatePort) {
			return false
		}
	}
	r.publishedMockTargets[AuthorizedEndpoint{Host: host, Port: port, Proto: proto}] = struct{}{}
	return true
}

func (r *GuardRuntime) RevokeConnectTarget(host string, port int, proto TransportProto) {
	r.mu.Lock()
	delete(r.publishedMockTargets, AuthorizedEndpoint{Host: host, Port: port, Proto: proto})
	r.mu.Unlock()
}

func (r *GuardRuntime) PublishController(ep ControllerEndpoint) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.policy == PolicyLocalMetadataOnly || ep.Kind == ControllerNone {
		return false
	}
	if r.policy == PolicyStrictLoopbackAllowlist {
		if ep.Kind == ControllerTCP && (ep.Host != "127.0.0.1" || ep.Port <= 0 || ep.Port == int(DefaultGatePort)) {
			return false
		}
		if (ep.Kind == ControllerNamedPipe || ep.Kind == ControllerUnixSocket) && ep.Path == "" {
			return false
		}
	}
	r.publishedControllers[ep.Key()] = struct{}{}
	return true
}

func (r *GuardRuntime) RevokeController(ep ControllerEndpoint) {
	r.mu.Lock()
	delete(r.publishedControllers, ep.Key())
	r.mu.Unlock()
}

func (r *GuardRuntime) CanBindPort(port uint16) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.policy == PolicyLocalMetadataOnly {
		return false
	}
	if r.policy == PolicyStrictLoopbackAllowlist && port == DefaultGatePort {
		return false
	}
	if _, ok := r.pendingGateBinds[port]; ok {
		return false
	}
	if _, ok := r.publishedGateListen[port]; ok {
		return false
	}
	if lease, ok := r.portReleaseLeases[port]; ok && !lease.IsFullyReleased() {
		return false
	}
	return true
}

func (r *GuardRuntime) AcquireOneTimeGateBind(port uint16, ownerEpoch uint64, gateInstanceID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.policy == PolicyLocalMetadataOnly {
		return errors.New("只读元数据模式禁止绑定监听端口")
	}
	if r.policy == PolicyStrictLoopbackAllowlist && port == DefaultGatePort {
		return errors.New("隔离测试模式严禁绑定生产门禁端口 17897")
	}
	if lease, ok := r.portReleaseLeases[port]; ok && !lease.IsFullyReleased() {
		return fmt.Errorf("端口 %d 仍有未完成释放租约（epoch=%d, listenerReleased=%v, probesDrained=%v）",
			port, lease.OwnerEpoch, lease.ListenerReleased, lease.ProbesDrained)
	}
	if active, ok := r.publishedGateListen[port]; ok {
		return fmt.Errorf("端口 %d 已被活跃门禁占用（epoch=%d）", port, active.ownerEpoch)
	}
	if pending, ok := r.pendingGateBinds[port]; ok {
		return fmt.Errorf("端口 %d 已有正在绑定的门禁实例（epoch=%d）", port, pending.ownerEpoch)
	}
	r.pendingGateBinds[port] = gateBindOwner{ownerEpoch: ownerEpoch, gateInstanceID: gateInstanceID}
	return nil
}

func (r *GuardRuntime) ReleaseUnusedPendingBind(port uint16, ownerEpoch uint64, gateInstanceID string) {
	r.mu.Lock()
	if pending, ok := r.pendingGateBinds[port]; ok && pending.ownerEpoch == ownerEpoch && pending.gateInstanceID == gateInstanceID {
		delete(r.pendingGateBinds, port)
	}
	r.mu.Unlock()
}

func (r *GuardRuntime) PublishGateListener(port uint16, ownerEpoch uint64, gateInstanceID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	pending, ok := r.pendingGateBinds[port]
	if !ok || pending.ownerEpoch != ownerEpoch || pending.gateInstanceID != gateInstanceID {
		return false
	}
	if lease, ok := r.portReleaseLeases[port]; ok && !lease.IsFullyReleased() {
		return false
	}
	delete(r.pendingGateBinds, port)
	r.publishedGateListen[port] = gateBindOwner{ownerEpoch: ownerEpoch, gateInstanceID: gateInstanceID}
	return true
}

func (r *GuardRuntime) RegisterPortReleaseLease(port uint16, ownerEpoch uint64, gateInstanceID string, listenerReleased, probesDrained bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if pending, ok := r.pendingGateBinds[port]; ok && pending.ownerEpoch == ownerEpoch && pending.gateInstanceID == gateInstanceID {
		delete(r.pendingGateBinds, port)
	}
	if active, ok := r.publishedGateListen[port]; ok && active.ownerEpoch == ownerEpoch && active.gateInstanceID == gateInstanceID {
		delete(r.publishedGateListen, port)
	}
	lease := PortReleaseLease{
		Port:             port,
		OwnerEpoch:       ownerEpoch,
		GateInstanceID:   gateInstanceID,
		ListenerReleased: listenerReleased,
		ProbesDrained:    probesDrained,
	}
	if lease.IsFullyReleased() {
		if existing, ok := r.portReleaseLeases[port]; ok && existing.OwnerEpoch == ownerEpoch && existing.GateInstanceID == gateInstanceID {
			delete(r.portReleaseLeases, port)
		}
	} else {
		r.portReleaseLeases[port] = lease
	}
}

func (r *GuardRuntime) CompleteListenerRelease(port uint16, ownerEpoch uint64, gateInstanceID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	lease, ok := r.portReleaseLeases[port]
	if !ok || lease.OwnerEpoch != ownerEpoch || lease.GateInstanceID != gateInstanceID {
		return false
	}
	lease.ListenerReleased = true
	if lease.IsFullyReleased() {
		delete(r.portReleaseLeases, port)
	} else {
		r.portReleaseLeases[port] = lease
	}
	return true
}

func (r *GuardRuntime) CompleteProbesDrained(port uint16, ownerEpoch uint64, gateInstanceID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	lease, ok := r.portReleaseLeases[port]
	if !ok || lease.OwnerEpoch != ownerEpoch || lease.GateInstanceID != gateInstanceID {
		return false
	}
	lease.ProbesDrained = true
	if lease.IsFullyReleased() {
		delete(r.portReleaseLeases, port)
	} else {
		r.portReleaseLeases[port] = lease
	}
	return true
}

func (r *GuardRuntime) ActiveLease(port uint16) (PortReleaseLease, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.portReleaseLeases[port]
	return l, ok
}

func (r *GuardRuntime) ValidateConnect(host string, port int, proto TransportProto, kind ConnectTargetKind) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch r.policy {
	case PolicyLive:
		return nil
	case PolicyLocalMetadataOnly:
		return fmt.Errorf("只读元数据模式禁止建立任何网络连接 (%s:%d)", host, port)
	case PolicyStrictLoopbackAllowlist:
		if host != "127.0.0.1" {
			return fmt.Errorf("隔离模式仅允许回环地址 127.0.0.1，拒绝 %s:%d", host, port)
		}
		if port <= 0 || port == int(DefaultGatePort) {
			return fmt.Errorf("隔离模式严禁连接生产门禁端口 17897 或无效端口 %d", port)
		}
		ep := AuthorizedEndpoint{Host: host, Port: port, Proto: proto}
		switch kind {
		case TargetGateUpstream, TargetMockTestServer, TargetDNSServer:
			if _, ok := r.publishedMockTargets[ep]; !ok {
				return fmt.Errorf("目标端点 %s:%d/%s 未在当前测试白名单中授权", host, port, proto)
			}
			return nil
		case TargetGateListener:
			if port > 65535 {
				return errors.New("端口越界")
			}
			if _, ok := r.publishedGateListen[uint16(port)]; !ok {
				return fmt.Errorf("门禁端口 127.0.0.1:%d 未处于已提交活跃状态", port)
			}
			return nil
		case TargetController:
			ctrlKey := fmt.Sprintf("tcp:%s:%d", host, port)
			_, okCtrl := r.publishedControllers[ctrlKey]
			_, okMock := r.publishedMockTargets[ep]
			if !okCtrl && !okMock {
				return fmt.Errorf("控制器端点 %s:%d 未在测试白名单中授权", host, port)
			}
			return nil
		}
	}
	return nil
}

func (r *GuardRuntime) ValidateControllerConnect(ep ControllerEndpoint) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch r.policy {
	case PolicyLive:
		return nil
	case PolicyLocalMetadataOnly:
		return errors.New("只读元数据模式禁止连接 Clash 控制器")
	case PolicyStrictLoopbackAllowlist:
		if _, ok := r.publishedControllers[ep.Key()]; !ok {
			return fmt.Errorf("控制器 %s 未在隔离测试白名单中授权", ep.DisplayDescription())
		}
		if ep.Kind == ControllerTCP && (ep.Host != "127.0.0.1" || ep.Port == int(DefaultGatePort)) {
			return errors.New("控制器地址非法或触碰 17897")
		}
		return nil
	}
	return nil
}

func (r *GuardRuntime) RegisterTempDir(dir string) {
	r.mu.Lock()
	r.registeredTempDirs[dir] = struct{}{}
	r.mu.Unlock()
}

func (r *GuardRuntime) UnregisterTempDir(dir string) {
	r.mu.Lock()
	delete(r.registeredTempDirs, dir)
	r.mu.Unlock()
}

func (r *GuardRuntime) RemainingTempDirs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for d := range r.registeredTempDirs {
		if _, err := os.Stat(d); err == nil {
			out = append(out, d)
		}
	}
	return out
}

func (r *GuardRuntime) RegisterChildOwner(id string) {
	r.mu.Lock()
	r.registeredChildren[id] = struct{}{}
	r.mu.Unlock()
}

func (r *GuardRuntime) UnregisterChildOwner(id string) {
	r.mu.Lock()
	delete(r.registeredChildren, id)
	r.mu.Unlock()
}

func (r *GuardRuntime) RemainingChildOwnerCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.registeredChildren)
}

// GateActivityChecker avoids circular imports between runtime and gate.
type GateActivityChecker interface {
	IsCommittedAndActive(expectedEpoch uint64, expectedInstanceID string) bool
}

type permitState int

const (
	permitReserved permitState = iota
	permitCancelledBeforeStart
	permitRunning
	permitDrained
)

type permitEntry struct {
	state  permitState
	cancel context.CancelFunc
}

// EpochCancellationToken provides atomic permit reservation, execution, instant revocation,
// interruptible retry backoff, and bounded drain waiting for 15s watchdog probes.
type EpochCancellationToken struct {
	Epoch          uint64
	GateInstanceID string
	GatePort       uint16

	mu      sync.Mutex
	cond    *sync.Cond
	revoked bool
	permits map[string]*permitEntry
}

func NewEpochCancellationToken(epoch uint64, gateInstanceID string, gatePort uint16) *EpochCancellationToken {
	t := &EpochCancellationToken{
		Epoch:          epoch,
		GateInstanceID: gateInstanceID,
		GatePort:       gatePort,
		permits:        make(map[string]*permitEntry),
	}
	t.cond = sync.NewCond(&t.mu)
	return t
}

func (t *EpochCancellationToken) IsRevoked() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.revoked
}

func (t *EpochCancellationToken) ReservePermit(gate GateActivityChecker) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.revoked || (gate != nil && !gate.IsCommittedAndActive(t.Epoch, t.GateInstanceID)) {
		return ""
	}
	id := NewID()
	t.permits[id] = &permitEntry{state: permitReserved}
	return id
}

// ActivatePermit atomically checks (!revoked && reserved && gate active) and returns a cancelable context.
func (t *EpochCancellationToken) ActivatePermit(
	permitID string,
	gate GateActivityChecker,
	parent context.Context,
	beforeLockBarrier func(),
) (context.Context, context.CancelFunc, bool) {
	if beforeLockBarrier != nil {
		beforeLockBarrier()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	entry, ok := t.permits[permitID]
	if !ok || t.revoked || entry.state != permitReserved || (gate != nil && !gate.IsCommittedAndActive(t.Epoch, t.GateInstanceID)) {
		if ok && entry.state == permitReserved {
			entry.state = permitCancelledBeforeStart
			t.cond.Broadcast()
		}
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(parent)
	entry.state = permitRunning
	entry.cancel = cancel
	return ctx, cancel, true
}

func (t *EpochCancellationToken) MarkPermitDrained(permitID string) {
	t.mu.Lock()
	if entry, ok := t.permits[permitID]; ok {
		entry.state = permitDrained
		entry.cancel = nil
	}
	t.cond.Broadcast()
	t.mu.Unlock()
}

// InterruptibleWait blocks for the requested duration unless Revoke() wakes it early.
// Returns true if the full interval elapsed without revocation.
func (t *EpochCancellationToken) InterruptibleWait(d time.Duration) bool {
	if d <= 0 {
		return !t.IsRevoked()
	}
	done := make(chan struct{})
	timer := time.AfterFunc(d, func() {
		t.mu.Lock()
		close(done)
		t.cond.Broadcast()
		t.mu.Unlock()
	})
	defer timer.Stop()

	t.mu.Lock()
	defer t.mu.Unlock()
	for !t.revoked {
		select {
		case <-done:
			return !t.revoked
		default:
			t.cond.Wait()
		}
	}
	return false
}

// Revoke cancels all pending & active permits immediately and returns active cancel funcs.
func (t *EpochCancellationToken) Revoke() []context.CancelFunc {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.revoked = true
	var cancels []context.CancelFunc
	for _, entry := range t.permits {
		switch entry.state {
		case permitReserved:
			entry.state = permitCancelledBeforeStart
		case permitRunning:
			if entry.cancel != nil {
				cancels = append(cancels, entry.cancel)
			}
		}
	}
	t.cond.Broadcast()
	return cancels
}

func (t *EpochCancellationToken) WaitUntilDrained(timeout time.Duration) bool {
	if t == nil {
		return true
	}
	done := make(chan struct{})
	timer := time.AfterFunc(timeout, func() {
		t.mu.Lock()
		close(done)
		t.cond.Broadcast()
		t.mu.Unlock()
	})
	defer timer.Stop()

	t.mu.Lock()
	defer t.mu.Unlock()
	for !t.allDrainedLocked() {
		select {
		case <-done:
			return t.allDrainedLocked()
		default:
			t.cond.Wait()
		}
	}
	return true
}

func (t *EpochCancellationToken) allDrainedLocked() bool {
	for _, entry := range t.permits {
		if entry.state == permitReserved || entry.state == permitRunning {
			return false
		}
	}
	return true
}
