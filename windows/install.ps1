<#
.SYNOPSIS
  Claude Airlock for Windows — 源码一键编译、隔离自测与本机安装脚本
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install.ps1
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -SkipTests -NoOpen
#>
param(
    [switch]$SkipTests,
    [switch]$NoOpen,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$ProjectDir = $PSScriptRoot
Push-Location $ProjectDir
try {
    Write-Host "==> [1/4] 检查 Go 编译工具链..." -ForegroundColor Cyan
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
        Write-Host "[ERROR] 未检测到 Go 编译器，请先安装 Go 1.26+：https://go.dev/dl/" -ForegroundColor Red
        exit 1
    }
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }

    Write-Host "==> [2/4] 编译原生 Windows WebView2 应用 ($arch)..." -ForegroundColor Cyan
    & .\scripts\build.ps1 -Arch $arch -OutDir .\build
    $builtExe = Resolve-Path ".\build\ClaudeAirlock-$arch.exe"

    if (-not $SkipTests) {
        Write-Host "==> [3/4] 运行全量隔离自测套件 (0 外网 / 0 线上写入)..." -ForegroundColor Cyan
        go test ./...
        if ($LASTEXITCODE -ne 0) { throw "go test failed" }
        # Build a temporary console-mode binary to display CLI test stdout cleanly on Windows
        $testExe = ".\build\claude-airlock-test.exe"
        $env:GOOS = "windows"; $env:GOARCH = $arch; $env:CGO_ENABLED = "0"
        go build -trimpath -o $testExe .\cmd\claude-airlock
        & $testExe --self-test
        if ($LASTEXITCODE -ne 0) { throw "--self-test failed" }
        & $testExe --test-fast-watchdog
        if ($LASTEXITCODE -ne 0) { throw "--test-fast-watchdog failed" }
        & $testExe --test-gate-cutoff
        if ($LASTEXITCODE -ne 0) { throw "--test-gate-cutoff failed" }
        & $testExe --test-lifecycle
        if ($LASTEXITCODE -ne 0) { throw "--test-lifecycle failed" }
        Remove-Item $testExe -ErrorAction SilentlyContinue
    } else {
        Write-Host "==> [3/4] 已跳过隔离自测 (-SkipTests)" -ForegroundColor Yellow
    }

    if ($DryRun) {
        Write-Host "✅ DryRun 完成，编译产物：$builtExe" -ForegroundColor Green
        exit 0
    }

    $installDir = Join-Path $env:LOCALAPPDATA "Programs\Claude Airlock"
    $targetExe = Join-Path $installDir "ClaudeAirlock.exe"

    Write-Host "==> [4/4] 安装到 $installDir ..." -ForegroundColor Cyan
    if (Get-Process -Name "ClaudeAirlock" -ErrorAction SilentlyContinue) {
        Write-Host "⚠️  检测到 ClaudeAirlock 正在运行。为防中断受守护的 Claude 会话，请先退出后再重新运行本脚本。" -ForegroundColor Yellow
        exit 2
    }

    New-Item -ItemType Directory -Force -Path (Join-Path $installDir "scripts") | Out-Null
    Copy-Item -Force $builtExe $targetExe
    Copy-Item -Force ".\scripts\setup-windows-firewall.ps1" (Join-Path $installDir "scripts\")
    Copy-Item -Force ".\scripts\print-firewall-paths.ps1" (Join-Path $installDir "scripts\")
    Copy-Item -Force ".\scripts\clash-dns-override.js" (Join-Path $installDir "scripts\")

    # Create Desktop & Start Menu shortcuts
    $wsh = New-Object -ComObject WScript.Shell
    foreach ($lnkPath in @(
        (Join-Path ([Environment]::GetFolderPath("Desktop")) "Claude护盾.lnk"),
        (Join-Path ([Environment]::GetFolderPath("Programs")) "Claude护盾.lnk")
    )) {
        $sc = $wsh.CreateShortcut($lnkPath)
        $sc.TargetPath = $targetExe
        $sc.WorkingDirectory = $installDir
        $sc.IconLocation = "$targetExe,0"
        $sc.Description = "Claude Airlock (AEGIS GATE) — Fail-Closed Windows Proxy Gatekeeper"
        $sc.Save()
    }

    Write-Host "`n✅ Claude Airlock 已成功安装至：$targetExe" -ForegroundColor Green
    Write-Host "   桌面与开始菜单快捷方式已创建。" -ForegroundColor Cyan
    if (-not $NoOpen) {
        Start-Process -FilePath $targetExe -WorkingDirectory $installDir
    }
} finally {
    Pop-Location
}
