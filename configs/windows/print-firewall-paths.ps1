<#
.SYNOPSIS
  只读探测本机已安装的 Claude Desktop、Update.exe、Claude Code CLI、IDE 扩展内置二进制与 Clash 配置路径
.DESCRIPTION
  纯只读脚本，不修改任何系统或防火墙配置，输出路径可直接用于配置 Fort Firewall 或 Windows Defender 防火墙。
#>
$ErrorActionPreference = "SilentlyContinue"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Claude护盾 (Windows) — 本机路径只读诊断工具" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "当前用户目录 : $env:USERPROFILE"
Write-Host "LocalAppData : $env:LOCALAPPDATA"
Write-Host "AppData      : $env:APPDATA"
Write-Host ""

Write-Host "[1] Claude Desktop 可执行文件：" -ForegroundColor Yellow
$desktopCandidates = @(
    (Join-Path $env:LOCALAPPDATA "AnthropicClaude\Claude.exe"),
    (Join-Path $env:LOCALAPPDATA "AnthropicClaude\Update.exe"),
    (Join-Path $env:LOCALAPPDATA "Programs\Claude\Claude.exe"),
    (Join-Path $env:ProgramFiles "Claude\Claude.exe"),
    (Join-Path $env:LOCALAPPDATA "Microsoft\WindowsApps\Claude.exe")
)
$anthDir = Join-Path $env:LOCALAPPDATA "AnthropicClaude"
if (Test-Path $anthDir) {
    Get-ChildItem $anthDir -Directory -Filter "app-*" | ForEach-Object {
        $desktopCandidates += (Join-Path $_.FullName "Claude.exe")
        $desktopCandidates += (Join-Path $_.FullName "Squirrel.exe")
    }
}
$foundAny = $false
foreach ($p in ($desktopCandidates | Select-Object -Unique)) {
    if (Test-Path $p) {
        if ($p -like "*\WindowsApps\*") {
            Write-Host "  ! $p  (Microsoft Store MSIX 版，建议换用官网 .exe 安装版)" -ForegroundColor Magenta
        } else {
            Write-Host "  ✓ $p" -ForegroundColor Green
        }
        $foundAny = $true
    }
}
if (-not $foundAny) { Write-Host "  (未检测到 Claude Desktop)" -ForegroundColor DarkGray }

Write-Host "`n[2] Claude Code CLI 与桌面内嵌二进制：" -ForegroundColor Yellow
$cliCandidates = @(
    (Join-Path $env:USERPROFILE ".local\bin\claude.exe"),
    (Join-Path $env:LOCALAPPDATA "claude\claude.exe"),
    (Join-Path $env:LOCALAPPDATA "Programs\claude\claude.exe"),
    (Join-Path $env:APPDATA "npm\claude.cmd"),
    (Join-Path $env:APPDATA "npm\claude.ps1")
)
$verDir = Join-Path $env:USERPROFILE ".local\share\claude\versions"
if (Test-Path $verDir) {
    Get-ChildItem $verDir -Recurse -Filter "*.exe" | ForEach-Object { $cliCandidates += $_.FullName }
}
$embeddedDir = Join-Path $env:APPDATA "Claude\claude-code"
if (Test-Path $embeddedDir) {
    Get-ChildItem $embeddedDir -Recurse -Filter "claude.exe" | ForEach-Object { $cliCandidates += $_.FullName }
}
$foundCLI = $false
foreach ($p in ($cliCandidates | Select-Object -Unique)) {
    if (Test-Path $p) {
        if ($p -like "*\npm\claude.*") {
            Write-Host "  ! $p  (npm 包装器实际由 node.exe 联网，建议改用官方原生 claude.exe)" -ForegroundColor Magenta
        } else {
            Write-Host "  ✓ $p" -ForegroundColor Green
        }
        $foundCLI = $true
    }
}
if (-not $foundCLI) { Write-Host "  (未检测到 Claude Code CLI)" -ForegroundColor DarkGray }

Write-Host "`n[3] IDE 扩展内置 Claude Code 二进制：" -ForegroundColor Yellow
$ideRoots = @(
    (Join-Path $env:USERPROFILE ".vscode\extensions"),
    (Join-Path $env:USERPROFILE ".cursor\extensions"),
    (Join-Path $env:USERPROFILE ".antigravity\extensions")
)
$foundIDE = $false
foreach ($root in $ideRoots) {
    if (Test-Path $root) {
        Get-ChildItem $root -Directory -Filter "anthropic.claude-code-*" | ForEach-Object {
            Get-ChildItem $_.FullName -Recurse -Filter "claude.exe" | ForEach-Object {
                Write-Host "  ✓ $($_.FullName)" -ForegroundColor Green
                $foundIDE = $true
            }
        }
    }
}
if (-not $foundIDE) { Write-Host "  (未检测到 IDE 扩展内置 claude.exe)" -ForegroundColor DarkGray }

Write-Host "`n[4] Clash 客户端配置目录：" -ForegroundColor Yellow
foreach ($c in @(
    @{ Name="Clash Verge Rev"; Path=(Join-Path $env:APPDATA "io.github.clash-verge-rev.clash-verge-rev") },
    @{ Name="Mihomo Party";    Path=(Join-Path $env:APPDATA "mihomo-party") },
    @{ Name="Clash Nyanpasu";  Path=(Join-Path $env:APPDATA "clash-nyanpasu") }
)) {
    if (Test-Path $c.Path) {
        Write-Host "  ✓ $($c.Name): $($c.Path)" -ForegroundColor Green
    }
}

Write-Host "`n[5] Windows 防火墙 ClaudeAirlock-ZeroDirect 规则：" -ForegroundColor Yellow
$rules = Get-NetFirewallRule -Group "ClaudeAirlock-ZeroDirect"
if ($rules) {
    Write-Host "  ✓ 已部署 $($rules.Count) 条出站规则" -ForegroundColor Green
} else {
    Write-Host "  ! 尚未部署（如需严格拦截 127.0.0.1:7897 回环，推荐使用 Fort Firewall，见 docs/FORT-FIREWALL-RULES.md）" -ForegroundColor Yellow
}
