<#
.SYNOPSIS
  Claude Airlock for Windows — Windows Defender Firewall (WFP) 零直连出站规则一键部署脚本
.DESCRIPTION
  在 Windows 内核 WFP 防火墙中为所有检测到的 Claude Desktop、Squirrel Update.exe 与 Claude Code CLI
  建立分组名为 "ClaudeAirlock-ZeroDirect" 的出站拦截规则：
    1) 封堵全部非回环公网 IPv4 (0.0.0.0-126.255.255.255, 128.0.0.0-255.255.255.255) 与非 ::1 IPv6 出站流量
    2) 默认启用本地回环端口围栏：封堵 127.0.0.1 的 1-17896 与 17898-65535 端口，确保 Claude 仅能通过 127.0.0.1:17897 门禁
    3) 对 Squirrel Update.exe 实施全拦截（Block Any），防止静默更新覆写可执行文件与绕过门禁
.PARAMETER Action
  Install (默认) | Remove | Status
.PARAMETER RelaxLocalhost
  若加上此开关，则仅封堵全部外网非回环直连，不对 127.0.0.1 其余端口设置围栏（类似 macOS LuLu Allow Localhost 模式）
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\setup-windows-firewall.ps1 -Action Install
  powershell -ExecutionPolicy Bypass -File .\scripts\setup-windows-firewall.ps1 -Action Status
  powershell -ExecutionPolicy Bypass -File .\scripts\setup-windows-firewall.ps1 -Action Remove
#>
[CmdletBinding()]
param(
    [ValidateSet("Install", "Remove", "Status")]
    [string]$Action = "Install",
    [switch]$RelaxLocalhost,
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"
$GroupName = "ClaudeAirlock-ZeroDirect"

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Find-ClaudeBinaries {
    $claudeExes = New-Object System.Collections.Generic.List[string]
    $updateExes = New-Object System.Collections.Generic.List[string]
    $seen = @{}

    function Add-IfExists([System.Collections.Generic.List[string]]$list, [string]$p) {
        if ([string]::IsNullOrWhiteSpace($p)) { return }
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            $full = (Resolve-Path -LiteralPath $p).Path
            $key = $full.ToLowerInvariant()
            if (-not $seen.ContainsKey($key)) {
                $seen[$key] = $true
                $list.Add($full)
            }
        }
    }

    $localApp = $env:LOCALAPPDATA
    $appData  = $env:APPDATA
    $homeDir  = $env:USERPROFILE
    $progFiles = $env:ProgramFiles

    # 1. Claude Desktop (Squirrel & NSIS installs)
    if ($localApp) {
        $anthRoot = Join-Path $localApp "AnthropicClaude"
        Add-IfExists $claudeExes (Join-Path $anthRoot "Claude.exe")
        Add-IfExists $updateExes (Join-Path $anthRoot "Update.exe")
        if (Test-Path -LiteralPath $anthRoot -PathType Container) {
            Get-ChildItem -LiteralPath $anthRoot -Directory -Filter "app-*" -ErrorAction SilentlyContinue | ForEach-Object {
                Add-IfExists $claudeExes (Join-Path $_.FullName "Claude.exe")
            }
        }
        Add-IfExists $claudeExes (Join-Path $localApp "Programs\Claude\Claude.exe")
        Add-IfExists $claudeExes (Join-Path $localApp "Programs\claude-desktop\Claude.exe")
    }
    if ($progFiles) {
        Add-IfExists $claudeExes (Join-Path $progFiles "Claude\Claude.exe")
    }

    # 2. Claude Code Native CLI
    if ($homeDir) {
        Add-IfExists $claudeExes (Join-Path $homeDir ".local\bin\claude.exe")
        $verDir = Join-Path $homeDir ".local\share\claude\versions"
        if (Test-Path -LiteralPath $verDir -PathType Container) {
            Get-ChildItem -LiteralPath $verDir -Recurse -Filter "*.exe" -ErrorAction SilentlyContinue | ForEach-Object {
                Add-IfExists $claudeExes $_.FullName
            }
        }
    }
    if ($localApp) {
        Add-IfExists $claudeExes (Join-Path $localApp "claude\claude.exe")
        Add-IfExists $claudeExes (Join-Path $localApp "Programs\claude\claude.exe")
    }
    if ($appData) {
        $ccDir = Join-Path $appData "Claude\claude-code"
        if (Test-Path -LiteralPath $ccDir -PathType Container) {
            Get-ChildItem -LiteralPath $ccDir -Recurse -Filter "claude.exe" -ErrorAction SilentlyContinue | ForEach-Object {
                Add-IfExists $claudeExes $_.FullName
            }
        }
    }

    return [PSCustomObject]@{
        ClaudeExes = $claudeExes
        UpdateExes = $updateExes
    }
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Claude Airlock — Windows Defender 防火墙零直连规则工具" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

if ($Action -eq "Status") {
    $profiles = Get-NetFirewallProfile
    foreach ($p in $profiles) {
        Write-Host ("  配置集 [{0,-7}] Enabled={1} DefaultOutbound={2}" -f $p.Name, $p.Enabled, $p.DefaultOutboundAction)
    }
    $rules = Get-NetFirewallRule -Group $GroupName -ErrorAction SilentlyContinue
    if (-not $rules) {
        Write-Host "`n[状态] 当前尚未部署任何 [$GroupName] 出站规则。" -ForegroundColor Yellow
    } else {
        Write-Host "`n[状态] 已部署 $($rules.Count) 条 [$GroupName] 规则：" -ForegroundColor Green
        $rules | Select-Object DisplayName, Enabled, Direction, Action | Format-Table -AutoSize
    }
    exit 0
}

if (-not (Test-IsAdmin)) {
    Write-Host "[ERROR] 修改 Windows 防火墙规则需要管理员权限，请右键以「管理员身份运行 PowerShell」。" -ForegroundColor Red
    if (-not $NoPause) { Read-Host "按回车键退出" }
    exit 1
}

if ($Action -eq "Remove") {
    $existing = Get-NetFirewallRule -Group $GroupName -ErrorAction SilentlyContinue
    if ($existing) {
        $existing | Remove-NetFirewallRule
        Write-Host "[OK] 已彻底移除 $($existing.Count) 条 [$GroupName] 防火墙规则。" -ForegroundColor Green
    } else {
        Write-Host "[INFO] 未检测到需要移除的 [$GroupName] 规则。" -ForegroundColor Yellow
    }
    if (-not $NoPause) { Read-Host "按回车键退出" }
    exit 0
}

# Action == Install
Write-Host "[1/3] 确认 Windows Defender 防火墙（域/专有/公用）已启用..." -ForegroundColor Cyan
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True

Write-Host "[2/3] 清理旧版 [$GroupName] 规则并扫描本机 Claude 可执行文件..." -ForegroundColor Cyan
Get-NetFirewallRule -Group $GroupName -ErrorAction SilentlyContinue | Remove-NetFirewallRule

$found = Find-ClaudeBinaries
if ($found.ClaudeExes.Count -eq 0 -and $found.UpdateExes.Count -eq 0) {
    Write-Host "[WARN] 当前账号目录下未发现已安装的 Claude.exe 或 claude.exe。" -ForegroundColor Yellow
    Write-Host "       请先安装官方 Claude 桌面端或 Claude Code CLI，然后重新运行此脚本。" -ForegroundColor Yellow
    if (-not $NoPause) { Read-Host "按回车键退出" }
    exit 2
}

Write-Host "[3/3] 正在部署内核级 WFP 零直连出站规则..." -ForegroundColor Cyan
$nonLoopbackRanges = @(
    "0.0.0.0-126.255.255.255",
    "128.0.0.0-255.255.255.255",
    "::/128",
    "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
)

$idx = 0
foreach ($exe in $found.ClaudeExes) {
    $idx++
    $shortName = Split-Path -Leaf $exe
    $rule1 = "ClaudeAirlock Block NonLoopback #$idx ($shortName)"
    New-NetFirewallRule `
        -DisplayName $rule1 `
        -Group $GroupName `
        -Direction Outbound `
        -Action Block `
        -Program $exe `
        -RemoteAddress $nonLoopbackRanges `
        -Profile Any `
        -Enabled True `
        -Description "Claude Airlock: 封堵 $exe 全部非回环外网直连流量，仅允许通过 127.0.0.1:17897 本地门禁" | Out-Null
    Write-Host "  [+非回环拦截] $exe" -ForegroundColor Green

    if (-not $RelaxLocalhost) {
        $rule2 = "ClaudeAirlock Localhost Fence #$idx ($shortName)"
        New-NetFirewallRule `
            -DisplayName $rule2 `
            -Group $GroupName `
            -Direction Outbound `
            -Action Block `
            -Protocol TCP `
            -Program $exe `
            -RemoteAddress "127.0.0.1" `
            -RemotePort @("1-17896", "17898-65535") `
            -Profile Any `
            -Enabled True `
            -Description "Claude Airlock: 零信任本地围栏，禁止 $exe 绕过 17897 直连 Clash 7897 等本地端口" | Out-Null
        Write-Host "  [+17897 围栏] $exe (仅放行 127.0.0.1:17897)" -ForegroundColor Green
    }
}

$uIdx = 0
foreach ($upd in $found.UpdateExes) {
    $uIdx++
    New-NetFirewallRule `
        -DisplayName "ClaudeAirlock Block Squirrel Updater #$uIdx" `
        -Group $GroupName `
        -Direction Outbound `
        -Action Block `
        -Program $upd `
        -RemoteAddress Any `
        -Profile Any `
        -Enabled True `
        -Description "Claude Airlock: 封堵 Squirrel Update.exe 静默自动更新，防止覆写程序锁" | Out-Null
    Write-Host "  [+封堵更新器] $upd (Block Any)" -ForegroundColor Green
}

$total = (Get-NetFirewallRule -Group $GroupName).Count
Write-Host ""
Write-Host "✅ 完成！共成功部署 $total 条 [$GroupName] 内核级防直连规则。" -ForegroundColor Green
Write-Host "   请返回「Claude护盾」，开启设置中的第 09 项开关并点击「重检」即可全绿就绪！" -ForegroundColor Cyan
if (-not $NoPause) { Read-Host "按回车键关闭窗口" }
