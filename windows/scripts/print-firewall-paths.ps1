<#
.SYNOPSIS
  只读探测本机已安装的 Claude Desktop、Update.exe、Claude Code CLI 与 Clash 配置路径
#>
$ErrorActionPreference = "SilentlyContinue"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Claude Airlock (Windows) — 本机路径只读诊断工具" -ForegroundColor Cyan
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
    }
}
$foundAny = $false
foreach ($p in ($desktopCandidates | Select-Object -Unique)) {
    if (Test-Path $p) {
        Write-Host "  ✓ $p" -ForegroundColor Green
        $foundAny = $true
    }
}
if (-not $foundAny) { Write-Host "  (未检测到 Claude Desktop)" -ForegroundColor DarkGray }

Write-Host "`n[2] Claude Code CLI 入口：" -ForegroundColor Yellow
$cliCandidates = @(
    (Join-Path $env:USERPROFILE ".local\bin\claude.exe"),
    (Join-Path $env:LOCALAPPDATA "claude\claude.exe"),
    (Join-Path $env:APPDATA "npm\claude.cmd"),
    (Join-Path $env:APPDATA "npm\claude.ps1")
)
$verDir = Join-Path $env:USERPROFILE ".local\share\claude\versions"
if (Test-Path $verDir) {
    Get-ChildItem $verDir -Recurse -Filter "*.exe" | ForEach-Object { $cliCandidates += $_.FullName }
}
$foundCLI = $false
foreach ($p in ($cliCandidates | Select-Object -Unique)) {
    if (Test-Path $p) {
        Write-Host "  ✓ $p" -ForegroundColor Green
        $foundCLI = $true
    }
}
if (-not $foundCLI) { Write-Host "  (未检测到 Claude Code CLI)" -ForegroundColor DarkGray }

Write-Host "`n[3] Clash 客户端配置目录：" -ForegroundColor Yellow
foreach ($c in @(
    @{ Name="Clash Verge Rev"; Path=(Join-Path $env:APPDATA "io.github.clash-verge-rev.clash-verge-rev") },
    @{ Name="Mihomo Party";    Path=(Join-Path $env:APPDATA "mihomo-party") },
    @{ Name="Clash Nyanpasu";  Path=(Join-Path $env:APPDATA "clash-nyanpasu") }
)) {
    if (Test-Path $c.Path) {
        Write-Host "  ✓ $($c.Name): $($c.Path)" -ForegroundColor Green
    }
}

Write-Host "`n[4] Windows 防火墙 ClaudeAirlock-ZeroDirect 规则：" -ForegroundColor Yellow
$rules = Get-NetFirewallRule -Group "ClaudeAirlock-ZeroDirect"
if ($rules) {
    Write-Host "  ✓ 已部署 $($rules.Count) 条出站规则" -ForegroundColor Green
} else {
    Write-Host "  ! 尚未部署（可管理员运行 .\scripts\setup-windows-firewall.ps1 -Action Install）" -ForegroundColor Yellow
}
