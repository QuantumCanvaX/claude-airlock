; Claude Airlock (AEGIS GATE) for Windows — NSIS 3.x Modern UI 2 Installer
Unicode true
!include "MUI2.nsh"
!include "FileFunc.nsh"

!ifndef APP_VERSION
  !define APP_VERSION "0.0.2"
!endif
!ifndef STAGE_DIR
  !define STAGE_DIR "..\build\nsis-stage"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "..\dist\0.0.2\Claude-Airlock-0.0.2-Windows-x64-Setup.exe"
!endif

!define APP_NAME       "Claude Airlock"
!define APP_CN_NAME    "Claude护盾"
!define APP_EXE        "ClaudeAirlock.exe"
!define APP_PUBLISHER  "Claude Airlock Contributors"
!define APP_URL        "https://github.com/QuantumCanvaX/claude-airlock"
!define UNINST_KEY     "Software\Microsoft\Windows\CurrentVersion\Uninstall\ClaudeAirlock"

Name "${APP_CN_NAME} (${APP_NAME}) v${APP_VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\Claude Airlock"
InstallDirRegKey HKCU "${UNINST_KEY}" "InstallLocation"
RequestExecutionLevel user
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show

; Version metadata on Setup.exe itself
VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey "ProductName"     "Claude Airlock (Windows)"
VIAddVersionKey "CompanyName"     "${APP_PUBLISHER}"
VIAddVersionKey "LegalCopyright"  "MIT License"
VIAddVersionKey "FileDescription" "Claude Airlock (AEGIS GATE) Windows Installer"
VIAddVersionKey "FileVersion"     "${APP_VERSION}.0"
VIAddVersionKey "ProductVersion"  "${APP_VERSION}"

; Modern UI 2 configuration
!define MUI_ABORTWARNING
!define MUI_ICON   "..\resources\AppIcon.ico"
!define MUI_UNICON "..\resources\AppIcon.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "立即启动 Claude护盾 (AEGIS GATE)"

; Installer Pages
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

; Uninstaller Pages
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

; Languages (Simplified Chinese default + English)
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

Section "主程序与配套安全脚本 (必需)" SecCore
  SectionIn RO
  SetOutPath "$INSTDIR"
  File "${STAGE_DIR}\${APP_EXE}"
  File "${STAGE_DIR}\LICENSE"
  File "${STAGE_DIR}\快速开始.txt"

  SetOutPath "$INSTDIR\scripts"
  File "${STAGE_DIR}\scripts\setup-windows-firewall.ps1"
  File "${STAGE_DIR}\scripts\print-firewall-paths.ps1"
  File "${STAGE_DIR}\scripts\clash-dns-override.js"

  SetOutPath "$INSTDIR\docs"
  File "${STAGE_DIR}\docs\INSTALL-GUIDE.md"
  File "${STAGE_DIR}\docs\USER-GUIDE.md"
  File "${STAGE_DIR}\docs\WINDOWS-FIREWALL-RULES.md"

  ; Write Uninstaller
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Register Add/Remove Programs (Per-User HKCU, zero UAC needed)
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName"     "${APP_CN_NAME} (${APP_NAME})"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion"  "${APP_VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher"       "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINST_KEY}" "URLInfoAbout"    "${APP_URL}"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon"     "$INSTDIR\${APP_EXE},0"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "${UNINST_KEY}" "EstimatedSize" "$0"

  ; Start Menu Shortcuts
  CreateDirectory "$SMPROGRAMS\Claude Airlock"
  CreateShortCut "$SMPROGRAMS\Claude Airlock\${APP_CN_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  CreateShortCut "$SMPROGRAMS\Claude Airlock\快速开始说明.lnk" "$INSTDIR\快速开始.txt"
  CreateShortCut "$SMPROGRAMS\Claude Airlock\卸载 Claude Airlock.lnk" "$INSTDIR\Uninstall.exe"

  ; Desktop Shortcut
  CreateShortCut "$DESKTOP\${APP_CN_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
SectionEnd

Function .onInstSuccess
  ; Informational check for WebView2 Runtime (non-blocking; app also has Edge --app= fallback)
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  StrCmp $0 "" check_hkcu webview_ok
check_hkcu:
  ReadRegStr $0 HKCU "SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  StrCmp $0 "" webview_missing webview_ok
webview_missing:
  MessageBox MB_ICONINFORMATION "未检测到 Microsoft Edge WebView2 Runtime。应用启动时将自动降级为 Edge 独立窗口模式；如需最佳原生渲染体验，建议安装 WebView2 Runtime。"
webview_ok:
FunctionEnd

Section "Uninstall"
  Delete "$DESKTOP\${APP_CN_NAME}.lnk"
  Delete "$SMPROGRAMS\Claude Airlock\${APP_CN_NAME}.lnk"
  Delete "$SMPROGRAMS\Claude Airlock\快速开始说明.lnk"
  Delete "$SMPROGRAMS\Claude Airlock\卸载 Claude Airlock.lnk"
  RMDir  "$SMPROGRAMS\Claude Airlock"

  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\快速开始.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir /r "$INSTDIR\scripts"
  RMDir /r "$INSTDIR\docs"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "${UNINST_KEY}"
  MessageBox MB_ICONINFORMATION "Claude Airlock 已卸载完成。个人配置保留在 %LOCALAPPDATA%\ClaudeAirlock（如需彻底清除可手动删除）。若此前启用了双端锁定或防火墙规则，请记得解除锁定或运行移除规则命令。"
SectionEnd
