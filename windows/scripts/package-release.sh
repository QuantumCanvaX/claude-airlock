#!/bin/zsh
# Cross-compiles Claude Airlock for Windows (x64 & arm64), runs full isolated self-tests,
# builds True Portable Green Editions (folder + x64/arm64 ZIP), NSIS Setup.exe, and SHA256SUMS.txt.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(tr -d '[:space:]' < "$PROJECT_DIR/VERSION")"
DIST_DIR="$PROJECT_DIR/dist/$VERSION"
STAGE_ROOT="$PROJECT_DIR/build/release-staging-$VERSION"

rm -rf "$DIST_DIR" "$STAGE_ROOT"
mkdir -p "$DIST_DIR" "$STAGE_ROOT"

cd "$PROJECT_DIR"

echo "==> [1/6] Running Go vet (host, windows/amd64, windows/arm64) & unit tests..."
go vet ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go vet ./...
go test ./...

echo "==> [2/6] Running full isolated self-test suite (T2~T6: 0 outbound / 0 live writes)..."
HOST_BIN="$STAGE_ROOT/claude-airlock-host-test"
go build -o "$HOST_BIN" ./cmd/claude-airlock
"$HOST_BIN" --self-test
"$HOST_BIN" --test-fast-watchdog
"$HOST_BIN" --test-gate-cutoff
"$HOST_BIN" --test-lifecycle
"$HOST_BIN" --live-check

echo "==> [3/6] Compiling Windows icon/manifest .syso resource (x64)..."
if command -v x86_64-w64-mingw32-windres >/dev/null 2>&1; then
  x86_64-w64-mingw32-windres \
    -i "$PROJECT_DIR/resources/app.rc" \
    -o "$PROJECT_DIR/cmd/claude-airlock/rsrc_windows_amd64.syso" \
    -O coff
fi

echo "==> [4/6] Cross-compiling Windows executables (x64 & arm64, CGO_ENABLED=0)..."
X64_EXE="$STAGE_ROOT/ClaudeAirlock-x64.exe"
ARM64_EXE="$STAGE_ROOT/ClaudeAirlock-arm64.exe"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-H=windowsgui -s -w" -o "$X64_EXE" ./cmd/claude-airlock
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-H=windowsgui -s -w" -o "$ARM64_EXE" ./cmd/claude-airlock

file "$X64_EXE" | grep -q "PE32+ executable (GUI) x86-64"
file "$ARM64_EXE" | grep -q "PE32+ executable (GUI) Aarch64"

write_installed_quickstart() {
  local out_file="$1"
  local arch_label="$2"
  printf '\xEF\xBB\xBF' > "$out_file"
  cat <<EOF | awk '{ printf "%s\r\n", $0 }' >> "$out_file"
Claude Airlock（Claude护盾）Windows 安装版 v${VERSION} — ${arch_label}
========================================================================

1. 快速启动（30 秒上手）
   ① 请先打开 Clash Verge Rev 或 Mihomo Party，切换到「全局模式 (Global)」并选好固定落地节点。
   ② 双击运行「ClaudeAirlock.exe」（桌面快捷方式：Claude护盾）。
   ③ 点击顶部横幅「立即配置」（或按 Ctrl+, 打开设置）：
      - 点击右上角「读取当前代理出口」，安全经代理自动填入你的期望出口 IPv4 与国家代码；
      - 在「订阅白名单」勾选允许使用的一个或多个 Clash 订阅，点击「保存并重新检测」。
   ④ 全部绿灯就绪后，点击「安全打开」(Ctrl+Enter) 启动受守护的 Claude 桌面端或 Claude Code 终端。

2. 进阶安全加固（强烈推荐）
   - 防 DNS 泄露：将 scripts\clash-dns-override.js 填入 Clash Verge Rev 全局扩展脚本。
   - Windows 内核级零直连防火墙（对标 macOS LuLu）：
     右键「以管理员身份运行 PowerShell」，执行：
       powershell -ExecutionPolicy Bypass -File ".\scripts\setup-windows-firewall.ps1" -Action Install
     或在应用第 09 项直接点击「一键部署防火墙规则」。

3. Windows SmartScreen 提示说明
   本项目为免费开源软件，未使用付费 EV 代码签名证书。若首次运行弹出蓝色 SmartScreen 提示，
   点击「更多信息」→「仍要运行」即可。

完整安装指引、操作指引与防火墙规则见 docs\ 目录。
EOF
}

write_green_readme() {
  local out_file="$1"
  local arch_label="$2"
  printf '\xEF\xBB\xBF' > "$out_file"
  cat <<EOF | awk '{ printf "%s\r\n", $0 }' >> "$out_file"
Claude Airlock（Claude护盾）纯绿色便携版 v${VERSION} — ${arch_label}
==========================================================================

【纯绿色版特性】
- 免安装、零写注册表、零写 %LOCALAPPDATA% / %APPDATA%！
- 根目录内置「.portable」标记文件与「data\」目录，所有配置 (config.json)、
  声誉缓存、脱敏日志 (data\logs\claude-guard.log) 与 WebView2 缓存全部自包含于本文件夹内的 data\ 目录。
- 支持拷贝到任意磁盘或 U 盘随身携带；不需要时先解锁双端并移除防火墙规则，直接删除本文件夹即 0 残留彻底卸载！

【30 秒快速使用】
1. 解压本绿色包到任意可写目录（例如 D:\Tools\ClaudeAirlock\，请勿放在只读的 C:\Program Files）。
2. 先启动 Clash Verge Rev 或 Mihomo Party，切换到「全局模式 (Global)」并选定固定海外落地节点。
3. 双击「ClaudeAirlock.exe」（或双击「Start-Green.bat」），左上角版本号会显示「v${VERSION} · 绿色版」。
4. 点击顶部「立即配置」（或 Ctrl+,）：
   - 点「读取当前代理出口」自动填入期望出口 IPv4 与国家代码；
   - 勾选允许的 Clash 订阅白名单，点击「保存并重新检测」；
   - 全绿后点「安全打开」(Ctrl+Enter) 启动受守护的 Claude 桌面端或 Claude Code 终端。

【Windows SmartScreen 首次拦截说明】
若首次运行弹出蓝色提示框，点「更多信息」→「仍要运行」即可。

【配套脚本】
- scripts\clash-dns-override.js          Clash 防 DNS 泄露全局扩展脚本
- scripts\setup-windows-firewall.ps1     Windows 内核 WFP 零直连防火墙规则一键部署/移除脚本
- scripts\print-firewall-paths.ps1       本机 Claude/Clash 路径只读诊断工具
- docs\                                  完整安装指引、操作指引与防火墙规格手册
EOF
}

stage_common() {
  local dir="$1"
  local exe_src="$2"
  mkdir -p "$dir/scripts" "$dir/docs"
  cp "$exe_src" "$dir/ClaudeAirlock.exe"
  cp "$PROJECT_DIR/LICENSE" "$dir/LICENSE"
  cp "$PROJECT_DIR/scripts/setup-windows-firewall.ps1" "$dir/scripts/"
  cp "$PROJECT_DIR/scripts/print-firewall-paths.ps1" "$dir/scripts/"
  cp "$PROJECT_DIR/scripts/clash-dns-override.js" "$dir/scripts/"
  cp "$PROJECT_DIR/docs/INSTALL-GUIDE.md" "$dir/docs/"
  cp "$PROJECT_DIR/docs/USER-GUIDE.md" "$dir/docs/"
  cp "$PROJECT_DIR/docs/WINDOWS-FIREWALL-RULES.md" "$dir/docs/"
}

stage_green_bundle() {
  local dir="$1"
  local exe_src="$2"
  local arch_label="$3"
  stage_common "$dir" "$exe_src"
  mkdir -p "$dir/data/logs" "$dir/data/caches"
  printf "Claude Airlock Portable Green Mode Marker — do not delete to keep all data inside .\\data\\\r\n" > "$dir/.portable"
  printf "@echo off\r\ncd /d \"%%~dp0\"\r\nstart \"\" \"%%~dp0ClaudeAirlock.exe\" --portable\r\n" > "$dir/Start-Green.bat"
  write_green_readme "$dir/README-PORTABLE.txt" "$arch_label"
}

zip_dir_utf8() {
  local src_dir="$1"
  local out_zip="$2"
  python3 - "$src_dir" "$out_zip" <<'PY'
import os, sys, zipfile

src_dir = os.path.abspath(sys.argv[1])
out_zip = os.path.abspath(sys.argv[2])
base_parent = os.path.dirname(src_dir)

with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for root, dirs, files in os.walk(src_dir):
        dirs.sort()
        files.sort()
        rel_root = os.path.relpath(root, base_parent).replace(os.sep, "/")
        if not files and not dirs:
            zf.writestr(rel_root + "/", b"")
        for f in files:
            full = os.path.join(root, f)
            rel = os.path.relpath(full, base_parent).replace(os.sep, "/")
            zf.write(full, rel)
PY
}

echo "==> [5/6] Packaging True Green Editions (folder + x64/arm64 ZIP) & NSIS Setup.exe..."
# A) Installed-mode staging for NSIS Setup.exe (NO .portable marker -> uses %LOCALAPPDATA%\ClaudeAirlock)
NSIS_STAGE="$STAGE_ROOT/nsis-x64"
stage_common "$NSIS_STAGE" "$X64_EXE"
write_installed_quickstart "$NSIS_STAGE/快速开始.txt" "Windows 10/11 x64 (Intel / AMD)"

SETUP_EXE="$DIST_DIR/Claude-Airlock-${VERSION}-Windows-x64-Setup.exe"
makensis \
  -DAPP_VERSION="$VERSION" \
  -DSTAGE_DIR="$NSIS_STAGE" \
  -DOUT_FILE="$SETUP_EXE" \
  "$PROJECT_DIR/installer/claude-airlock.nsi"
file "$SETUP_EXE"

# B) True Portable Green staging (WITH .portable marker + data\ + Start-Green.bat)
X64_GREEN="$STAGE_ROOT/Claude-Airlock-${VERSION}-Windows-x64-Green"
ARM64_GREEN="$STAGE_ROOT/Claude-Airlock-${VERSION}-Windows-arm64-Green"
stage_green_bundle "$X64_GREEN" "$X64_EXE" "Windows 10/11 x64 (Intel / AMD)"
stage_green_bundle "$ARM64_GREEN" "$ARM64_EXE" "Windows 11 ARM64 (Snapdragon / Surface)"

# Copy unpacked ready-to-use x64 Green directory into dist/ AND create Windows-safe Portable ZIPs
cp -R "$X64_GREEN" "$DIST_DIR/Claude-Airlock-${VERSION}-Windows-x64-Green"
zip_dir_utf8 "$X64_GREEN" "$DIST_DIR/Claude-Airlock-${VERSION}-Windows-x64-Portable.zip"
zip_dir_utf8 "$ARM64_GREEN" "$DIST_DIR/Claude-Airlock-${VERSION}-Windows-arm64-Portable.zip"

echo "==> [6/6] Generating SHA256SUMS.txt ..."
(
  cd "$DIST_DIR"
  shasum -a 256 Claude-Airlock-"${VERSION}"-Windows-*.exe Claude-Airlock-"${VERSION}"-Windows-*.zip > SHA256SUMS.txt
)

rm -rf "$STAGE_ROOT"

echo ""
echo "✅ Windows release packages (Setup + True Green Editions) ready in: $DIST_DIR"
ls -lh "$DIST_DIR"
cat "$DIST_DIR/SHA256SUMS.txt"
