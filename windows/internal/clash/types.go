package clash

import (
	"fmt"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/config"
	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
	"github.com/QuantumCanvaX/claude-airlock/windows/internal/winapi"
)

type ClientType string

const (
	ClientClashVergeRev ClientType = "Clash Verge Rev"
	ClientMihomoParty   ClientType = "Mihomo Party"
	ClientClashNyanpasu ClientType = "Clash Nyanpasu"
	ClientUnknown       ClientType = "未检测到 Clash 客户端"
)

type RouteStatusKind int

const (
	RouteUnverified RouteStatusKind = iota
	RouteVerified
	RouteDenied
)

type RouteResolutionStatus struct {
	Kind        RouteStatusKind
	LeafNode    string
	RouteGroup  string
	DialerProxy string
	Reason      string
}

func RouteStatusVerified(leaf, group, dialer string) RouteResolutionStatus {
	return RouteResolutionStatus{Kind: RouteVerified, LeafNode: leaf, RouteGroup: group, DialerProxy: dialer}
}

func RouteStatusUnverified(reason string) RouteResolutionStatus {
	return RouteResolutionStatus{Kind: RouteUnverified, Reason: reason}
}

func RouteStatusDenied(reason string) RouteResolutionStatus {
	return RouteResolutionStatus{Kind: RouteDenied, Reason: reason}
}

var (
	BusinessHosts    = []string{"claude.ai", "anthropic.com", "api.anthropic.com"}
	AuxiliaryHosts   = []string{"ipinfo.io", "ip.net.coffee", "ip-api.com", "ipwho.is"}
	AllRequiredHosts = []string{"claude.ai", "anthropic.com", "api.anthropic.com", "ipinfo.io", "ip.net.coffee", "ip-api.com", "ipwho.is"}
	NonLeafNodeTypes = map[string]bool{
		"Direct":      true,
		"Reject":      true,
		"RejectDrop":  true,
		"Compatible":  true,
		"Pass":        true,
		"URLTest":     true,
		"Fallback":    true,
		"LoadBalance": true,
		"Selector":    true,
	}
)

type Environment struct {
	ClientType              ClientType
	ConfigDir               string
	ProxyPort               int
	DNSEnabled              bool
	DNSListenHost           string
	DNSListenPort           int
	Controller              rt.ControllerEndpoint
	ControllerVerifiedLocal bool
	UnsafeEndpointReason    string
	CoreRunning             bool
	CoreProcessName         string
	CorePID                 uint32
	GUIRunning              bool
	FirewallStatus          winapi.FirewallStatus
	CurrentProfileUID       string
	CurrentProfileName      string
	CurrentProfileHost      string
	CurrentProfileURL       string
	AvailableProfiles       []config.ClashProfileInfo
	Mode                    string // "" means unknown / nil
	TUNEnabled              bool
	CoreIPv6                *bool // nil means unknown (fail-closed!)
	SelectedNode            string
	SelectedNodeType        string
	SelectedNodeDialerProxy string
	EffectiveRouteGroup     string
	RuleRouteWarning        string
	BusinessRouteStatus     RouteResolutionStatus
	DestinationRoutes       map[string]RouteResolutionStatus
	SubscriptionProxyNames  []string
}

func NewEnvironment() Environment {
	return Environment{
		ClientType:          ClientUnknown,
		ProxyPort:           7897,
		DNSListenHost:       "127.0.0.1",
		DNSListenPort:       53,
		EffectiveRouteGroup: "GLOBAL",
		BusinessRouteStatus: RouteStatusUnverified("尚未完成路由解析"),
		DestinationRoutes:   make(map[string]RouteResolutionStatus),
	}
}

func (e Environment) ProxyURL() string {
	return fmt.Sprintf("http://127.0.0.1:%d", e.ProxyPort)
}

type TestOverrides struct {
	OverrideExpectedIP    string
	OverrideExitIP        string
	OverrideScore         *float64
	OverrideProfileUID    string
	OverrideProfileName   string
	OverrideSelectedNode  string
	ForceClashStopped     bool
	ForceFirewallStopped  bool
	ForceScoreUnavailable bool
	ForceDNSLeakIP        string
	ForceIPv6Unverified   bool
}
