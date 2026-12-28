<#
.SYNOPSIS
  Claude Airlock for Windows — 仓库根目录快捷入口，转发至 .\windows\install.ps1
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
$TargetScript = Join-Path $PSScriptRoot "windows\install.ps1"
if (-not (Test-Path -LiteralPath $TargetScript)) {
    throw "未找到 Windows 安装脚本：$TargetScript"
}

& $TargetScript @PSBoundParameters
exit $LASTEXITCODE
