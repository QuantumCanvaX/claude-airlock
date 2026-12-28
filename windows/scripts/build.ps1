<#
.SYNOPSIS
  原生 Windows 一键编译脚本（零 CGO，输出 ClaudeAirlock.exe）
#>
param(
    [ValidateSet("amd64", "arm64")]
    [string]$Arch = "amd64",
    [string]$OutDir = ".\build"
)

$ErrorActionPreference = "Stop"
$ProjectDir = Split-Path -Parent $PSScriptRoot
Push-Location $ProjectDir
try {
    $Version = (Get-Content -LiteralPath ".\VERSION" -Raw).Trim()
    if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }

    $env:GOOS = "windows"
    $env:GOARCH = $Arch
    $env:CGO_ENABLED = "0"

    $OutExe = Join-Path $OutDir "ClaudeAirlock-$Arch.exe"
    Write-Host "==> Compiling ClaudeAirlock v$Version for windows/$Arch (CGO_ENABLED=0)..." -ForegroundColor Cyan
    go build -trimpath -ldflags="-H=windowsgui -s -w" -o $OutExe .\cmd\claude-airlock
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }

    Write-Host "✅ Built successfully: $OutExe" -ForegroundColor Green
} finally {
    Pop-Location
}
