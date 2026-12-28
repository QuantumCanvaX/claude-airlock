package firewall

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/QuantumCanvaX/claude-airlock/windows/internal/winapi"
)

const RuleGroupName = "ClaudeAirlock-ZeroDirect"

// SetupScriptPath locates the bundled setup-windows-firewall.ps1 next to the executable or in ./scripts/.
func SetupScriptPath() string {
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exe)
		for _, candidate := range []string{
			filepath.Join(dir, "scripts", "setup-windows-firewall.ps1"),
			filepath.Join(dir, "setup-windows-firewall.ps1"),
			filepath.Join(dir, "..", "scripts", "setup-windows-firewall.ps1"),
		} {
			if _, err := os.Stat(candidate); err == nil {
				return candidate
			}
		}
	}
	if _, err := os.Stat(filepath.Join("scripts", "setup-windows-firewall.ps1")); err == nil {
		abs, _ := filepath.Abs(filepath.Join("scripts", "setup-windows-firewall.ps1"))
		return abs
	}
	return ""
}

// LaunchSetupElevated triggers a UAC-elevated PowerShell run of setup-windows-firewall.ps1.
func LaunchSetupElevated(action string) error {
	script := SetupScriptPath()
	if script == "" {
		return fmt.Errorf("未找到防火墙部署脚本 scripts\\setup-windows-firewall.ps1")
	}
	if action == "" {
		action = "Install"
	}
	return winapi.RunElevatedPowerShell(script, "-Action", action)
}

// IsHealthy returns true when Windows Firewall service is running, all active profiles are on,
// and ClaudeAirlock-ZeroDirect outbound block rules are installed and enabled.
func IsHealthy(st winapi.FirewallStatus) (bool, string, string) {
	if !st.ServiceRunning {
		return false, "防火墙服务未运行", "Windows Defender 防火墙服务（MpsSvc / BFE）未运行，无法实施内核级零直连拦截"
	}
	if !st.PrivateEnabled && !st.PublicEnabled && !st.DomainEnabled {
		return false, "防火墙配置已关闭", "Windows Defender 防火墙所有网络配置文件（专有/公用/域）均已关闭，请在 Windows 安全中心启用"
	}
	if !st.PrivateEnabled || !st.PublicEnabled {
		return false, "部分配置文件已关闭", "Windows 防火墙的专有网络或公用网络未全部启用，切换网络时存在出站直连风险"
	}
	if st.RuleCount == 0 || !st.HasBlockNonLB {
		return false, "缺少零直连规则", "Windows 防火墙在线，但尚未部署「ClaudeAirlock-ZeroDirect」出站封堵规则（点击下方按钮一键部署，或运行 scripts\\setup-windows-firewall.ps1）"
	}
	return true,
		fmt.Sprintf("WFP 在线 · %d 条零直连规则生效", st.RuleCount),
		"Windows Defender 防火墙（MpsSvc/BFE）与 ClaudeAirlock-ZeroDirect 出站拦截规则已激活，封堵所有非 127.0.0.1:17897 直连流量"
}
