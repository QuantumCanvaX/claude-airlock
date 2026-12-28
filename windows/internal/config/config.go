package config

import (
	"encoding/json"
	"net/url"
	"os"
	"strings"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/ipmask"
	rt "github.com/QuantumCanvaX/claude-airlock/windows/internal/runtime"
)

const AppVersion = "0.0.3"

type LaunchTarget string

const (
	LaunchTargetDesktop LaunchTarget = "desktop"
	LaunchTargetCLI     LaunchTarget = "cli"
)

func (t LaunchTarget) DisplayName() string {
	switch t {
	case LaunchTargetCLI:
		return "Claude Code 终端"
	default:
		return "Claude 桌面端"
	}
}

type TerminalChoice string

const (
	TerminalAuto       TerminalChoice = "auto"
	TerminalWT         TerminalChoice = "wt"
	TerminalPwsh       TerminalChoice = "pwsh"
	TerminalPowerShell TerminalChoice = "powershell"
	TerminalCMD        TerminalChoice = "cmd"
)

func (c TerminalChoice) DisplayName() string {
	switch c {
	case TerminalWT:
		return "Windows Terminal"
	case TerminalPwsh:
		return "PowerShell 7"
	case TerminalPowerShell:
		return "PowerShell"
	case TerminalCMD:
		return "CMD"
	default:
		return "自动选择"
	}
}

type AppThemeMode string

const (
	ThemeLight AppThemeMode = "light"
	ThemeDark  AppThemeMode = "dark"
)

type ClashProfileInfo struct {
	UID       string `json:"uid"`
	Name      string `json:"name"`
	Host      string `json:"host"`
	URL       string `json:"url"`
	IsCurrent bool   `json:"isCurrent"`
}

func (p ClashProfileInfo) DisplayName() string {
	n := strings.TrimSpace(p.Name)
	if n != "" {
		return n
	}
	if p.UID != "" {
		return "UID: " + p.UID
	}
	return "未命名订阅"
}

type AllowedSubscriptionProfile struct {
	ID   string `json:"id"`
	URL  string `json:"url"`
	Host string `json:"host"`
	Name string `json:"name"`
	UID  string `json:"uid"`
}

func NewAllowedFromClashProfile(p ClashProfileInfo) AllowedSubscriptionProfile {
	u := strings.TrimSpace(p.URL)
	h := strings.TrimSpace(p.Host)
	if h == "" && u != "" {
		if parsed, err := url.Parse(u); err == nil && parsed.Hostname() != "" {
			h = parsed.Hostname()
		}
	}
	return AllowedSubscriptionProfile{
		ID:   rt.NewID(),
		URL:  u,
		Host: h,
		Name: strings.TrimSpace(p.Name),
		UID:  strings.TrimSpace(p.UID),
	}
}

func (a AllowedSubscriptionProfile) IsConfigured() bool {
	return strings.TrimSpace(a.URL) != "" ||
		strings.TrimSpace(a.Host) != "" ||
		strings.TrimSpace(a.UID) != "" ||
		strings.TrimSpace(a.Name) != ""
}

func (a AllowedSubscriptionProfile) EffectiveHost() string {
	if h := strings.TrimSpace(a.Host); h != "" {
		return h
	}
	if u := strings.TrimSpace(a.URL); u != "" {
		if parsed, err := url.Parse(u); err == nil && parsed.Hostname() != "" {
			return parsed.Hostname()
		}
	}
	return ""
}

func (a AllowedSubscriptionProfile) MatchesClashProfileSelection(profile ClashProfileInfo) bool {
	myURL := NormalizeSubscriptionURL(a.URL)
	profileURL := NormalizeSubscriptionURL(profile.URL)
	if myURL != "" {
		return profileURL != "" && myURL == profileURL
	}
	myUID := strings.TrimSpace(a.UID)
	if myUID != "" && profile.UID != "" {
		return myUID == profile.UID
	}
	return false
}

// GuardConfig stores user policy & UI preferences in %LOCALAPPDATA%\ClaudeAirlock\config.json.
type GuardConfig struct {
	ExpectedIP            string                       `json:"expectedIP"`
	ExpectedCountry       string                       `json:"expectedCountry"`
	MinScore              float64                      `json:"minScore"`
	ExpectedProfileUID    string                       `json:"expectedProfileUID"`
	ExpectedProfileName   string                       `json:"expectedProfileName"`
	ExpectedProfileHost   string                       `json:"expectedProfileHost"`
	ExpectedProfileURL    string                       `json:"expectedProfileURL"`
	AllowedProfiles       []AllowedSubscriptionProfile `json:"allowedProfiles"`
	LaunchTarget          LaunchTarget                 `json:"launchTarget"`
	TerminalChoice        TerminalChoice               `json:"terminalChoice"`
	CLIWorkingDirectory   string                       `json:"cliWorkingDirectory"`
	MaxLatencyMs          int                          `json:"maxLatencyMs"`
	RequireGlobalMode     bool                         `json:"requireGlobalMode"`
	RequireFirewall       bool                         `json:"requireFirewall"`
	EnableDirectIPv6Probe bool                         `json:"enableDirectIPv6Probe"`
	ThemeMode             AppThemeMode                 `json:"themeMode"`
}

func DefaultConfig() GuardConfig {
	home, _ := os.UserHomeDir()
	return GuardConfig{
		ExpectedIP:            "",
		ExpectedCountry:       "JP",
		MinScore:              85.0,
		AllowedProfiles:       []AllowedSubscriptionProfile{},
		LaunchTarget:          LaunchTargetDesktop,
		TerminalChoice:        TerminalAuto,
		CLIWorkingDirectory:   home,
		MaxLatencyMs:          6000,
		RequireGlobalMode:     true,
		RequireFirewall:       false, // Auto-enabled once Windows Firewall rules are deployed or toggled in settings
		EnableDirectIPv6Probe: false,
		ThemeMode:             ThemeLight,
	}
}

func (c GuardConfig) IsSetupComplete() bool {
	return strings.TrimSpace(c.ExpectedIP) != "" && len(c.EffectiveAllowedProfiles()) > 0
}

func (c GuardConfig) EffectiveAllowedProfiles() []AllowedSubscriptionProfile {
	var explicit []AllowedSubscriptionProfile
	for _, entry := range c.AllowedProfiles {
		if entry.IsConfigured() {
			explicit = append(explicit, entry)
		}
	}
	if len(explicit) > 0 {
		return explicit
	}
	legacy := AllowedSubscriptionProfile{
		ID:   "legacy",
		URL:  c.ExpectedProfileURL,
		Host: c.ExpectedProfileHost,
		Name: c.ExpectedProfileName,
		UID:  c.ExpectedProfileUID,
	}
	if legacy.IsConfigured() {
		return []AllowedSubscriptionProfile{legacy}
	}
	return nil
}

func (c *GuardConfig) NormalizeAndSyncAllowedProfiles() {
	var cleaned []AllowedSubscriptionProfile
	seen := make(map[string]struct{})
	for _, entry := range c.AllowedProfiles {
		entry.URL = strings.TrimSpace(entry.URL)
		entry.Host = strings.TrimSpace(entry.Host)
		entry.Name = strings.TrimSpace(entry.Name)
		entry.UID = strings.TrimSpace(entry.UID)
		if entry.ID == "" {
			entry.ID = rt.NewID()
		}
		if entry.URL != "" {
			if parsed, err := url.Parse(entry.URL); err == nil && parsed.Hostname() != "" {
				entry.Host = parsed.Hostname()
			}
		}
		if !entry.IsConfigured() {
			continue
		}
		normURL := NormalizeSubscriptionURL(entry.URL)
		var dedupKey string
		if normURL != "" {
			dedupKey = "url:" + normURL
		} else {
			dedupKey = "meta:" + entry.UID + "|" + strings.ToLower(entry.Host) + "|" + entry.Name
		}
		if _, exists := seen[dedupKey]; !exists {
			seen[dedupKey] = struct{}{}
			cleaned = append(cleaned, entry)
		}
	}
	if cleaned == nil {
		cleaned = []AllowedSubscriptionProfile{}
	}
	c.AllowedProfiles = cleaned
	if len(cleaned) > 0 {
		c.ExpectedProfileURL = cleaned[0].URL
		c.ExpectedProfileHost = cleaned[0].Host
		c.ExpectedProfileName = cleaned[0].Name
		c.ExpectedProfileUID = cleaned[0].UID
	} else {
		c.ExpectedProfileURL = ""
		c.ExpectedProfileHost = ""
		c.ExpectedProfileName = ""
		c.ExpectedProfileUID = ""
	}
}

// UnmarshalJSON preserves legacy single-profile auto-migration while respecting explicit empty allowedProfiles:[].
func (c *GuardConfig) UnmarshalJSON(data []byte) error {
	*c = DefaultConfig()
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return err
	}
	type alias GuardConfig
	aux := (*alias)(c)
	if err := json.Unmarshal(data, aux); err != nil {
		return err
	}
	if _, hasExplicit := rawMap["allowedProfiles"]; hasExplicit {
		if c.AllowedProfiles == nil {
			c.AllowedProfiles = []AllowedSubscriptionProfile{}
		}
		// Keep empty allowedProfiles fail-closed when explicitly serialized as [].
		if len(c.AllowedProfiles) == 0 {
			c.ExpectedProfileURL = ""
			c.ExpectedProfileHost = ""
			c.ExpectedProfileName = ""
			c.ExpectedProfileUID = ""
		}
	} else {
		legacy := AllowedSubscriptionProfile{
			ID:   rt.NewID(),
			URL:  c.ExpectedProfileURL,
			Host: c.ExpectedProfileHost,
			Name: c.ExpectedProfileName,
			UID:  c.ExpectedProfileUID,
		}
		if legacy.IsConfigured() {
			c.AllowedProfiles = []AllowedSubscriptionProfile{legacy}
		} else {
			c.AllowedProfiles = []AllowedSubscriptionProfile{}
		}
	}
	if c.ThemeMode != ThemeDark {
		c.ThemeMode = ThemeLight
	}
	if c.LaunchTarget != LaunchTargetCLI {
		c.LaunchTarget = LaunchTargetDesktop
	}
	if c.CLIWorkingDirectory == "" {
		c.CLIWorkingDirectory, _ = os.UserHomeDir()
	}
	return nil
}

func Load(paths GuardPaths) GuardConfig {
	data, err := os.ReadFile(paths.ConfigPath())
	if err != nil {
		return DefaultConfig()
	}
	var cfg GuardConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return DefaultConfig()
	}
	return cfg
}

func (c GuardConfig) Save(paths GuardPaths) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomicPrivate(paths.ConfigPath(), data)
}

func NormalizeSubscriptionURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if u, err := url.Parse(trimmed); err == nil && u.Hostname() != "" {
		u.Scheme = strings.ToLower(u.Scheme)
		host := strings.ToLower(u.Hostname())
		if port := u.Port(); port != "" {
			u.Host = host + ":" + port
		} else {
			u.Host = host
		}
		for len(u.Path) > 1 && strings.HasSuffix(u.Path, "/") {
			u.Path = strings.TrimSuffix(u.Path, "/")
		}
		return u.String()
	}
	for len(trimmed) > 1 && strings.HasSuffix(trimmed, "/") {
		trimmed = strings.TrimSuffix(trimmed, "/")
	}
	return trimmed
}

func MaskSubscriptionURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if u, err := url.Parse(trimmed); err == nil && u.Hostname() != "" {
		scheme := strings.ToLower(u.Scheme)
		if scheme == "" {
			scheme = "http"
		}
		maskedHost := ipmask.MaskPublicIPs(u.Hostname())
		portPart := ""
		if p := u.Port(); p != "" {
			portPart = ":" + p
		}
		path := u.Path
		var maskedPath string
		if path == "" || path == "/" {
			if u.RawQuery != "" {
				maskedPath = "/?***"
			}
		} else {
			seg := strings.Trim(path, "/")
			prefix := ""
			if len(seg) > 4 {
				prefix = seg[:4]
			}
			maskedPath = "/" + prefix + "***"
		}
		return scheme + "://" + maskedHost + portPart + maskedPath
	}
	return ipmask.MaskPublicIPs(trimmed)
}
