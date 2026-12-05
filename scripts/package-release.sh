#!/bin/zsh
# Builds CPU-specific macOS .dmg release packages (arm64 Apple Silicon & x86_64 Intel)
# and generates SHA256SUMS.txt under ./dist/<version>/.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DEFAULT_VERSION="0.0.1"
if [[ -f "$PROJECT_DIR/VERSION" ]]; then
  DEFAULT_VERSION="$(tr -d '[:space:]' < "$PROJECT_DIR/VERSION")"
fi

VERSION="${1:-$DEFAULT_VERSION}"
DIST_DIR="$PROJECT_DIR/dist/$VERSION"
STAGING_ROOT="$PROJECT_DIR/build/release-staging-$VERSION"
APP_NAME="Claude 安全启动.app"

rm -rf "$DIST_DIR" "$STAGING_ROOT"
mkdir -p "$DIST_DIR" "$STAGING_ROOT"

chmod +x "$PROJECT_DIR/build.sh"

HOST_ARCH="$(uname -m)"
HAS_ROSETTA=0
if arch -x86_64 /usr/bin/true >/dev/null 2>&1; then
  HAS_ROSETTA=1
fi

write_dmg_readme() {
  local out_file="$1"
  local arch_label="$2"
  cat > "$out_file" <<EOF
Claude Airlock（Claude 安全启动）v${VERSION} — ${arch_label}
====================================================================

1. 安装步骤
   将「Claude 安全启动.app」拖拽到「Applications」文件夹即可完成安装。

2. 首次打开若 macOS 提示“无法验证开发者”或“已损坏”
   本项目为纯开源免费工具，使用本机 ad-hoc 签名（未接入付费 Apple 开发者公证）。
   打开系统「终端」，执行以下一行命令移除浏览器下载隔离属性即可正常打开：

     xattr -cr "/Applications/Claude 安全启动.app"

3. 30 秒快速配置
   ① 请先启动 Clash Verge Rev 或 Mihomo Party，切换至 Global 全局模式并选好固定落地节点。
   ② 打开「Claude 安全启动」，点击顶部「立即配置」（或按 ⌘, 打开设置）。
   ③ 在「出口与声誉校验」点击「读取当前代理出口」自动填入出口 IP 与国家代码。
   ④ 在「订阅白名单」勾选允许使用的一个或多个 Clash 订阅，点击「保存并重新检测」。
   ⑤ 若已安装 LuLu 防火墙：先在 LuLu Rules 给「Claude 安全启动.app」放行 127.0.0.1:*，
      再在 LuLu 设置中取消勾选「允许 localhost 流量 (Allow Localhost)」，彻底锁死 17897 门禁。
   ⑥ 如需启用桌面端 + ShipIt 权限锁，请在「系统设置 → 隐私与安全性 → App 管理」勾选「Claude 安全启动」。
   ⑦ 9 项全绿后点击「安全打开」即可受守护启动 Claude 桌面端或 Claude Code 终端。

更多文档、Shell 护栏脚本（install-shell-guard.sh）、防 DNS 泄露脚本与 LuLu 规则见项目主页：
https://github.com/QuantumCanvaX/claude-airlock
EOF
}

build_and_package_arch() {
  local arch="$1"
  local arch_label="$2"
  local arch_build_dir="$STAGING_ROOT/build-$arch"
  local dmg_stage="$STAGING_ROOT/dmg-$arch"
  local dmg_name="Claude-Airlock-${VERSION}-macOS-${arch}.dmg"
  local dmg_path="$DIST_DIR/$dmg_name"
  local app_bundle="$arch_build_dir/$APP_NAME"
  local bin_path="$app_bundle/Contents/MacOS/claude-guard"

  echo ""
  echo "===================================================================="
  echo "==> Building macOS $arch ($arch_label) v$VERSION ..."
  echo "===================================================================="
  "$PROJECT_DIR/build.sh" --arch "$arch" --version "$VERSION" --out-dir "$arch_build_dir"

  echo "==> Verifying binary architecture, minos 13.0 & signature ($arch)..."
  file "$bin_path"
  file "$bin_path" | grep -q "$arch"
  otool -l "$bin_path" | grep -A 3 "LC_BUILD_VERSION" | grep -q "minos 13.0"
  codesign --verify --deep --strict "$app_bundle"

  if [[ "$arch" == "$HOST_ARCH" ]]; then
    echo "==> Running full isolated self-test suite natively ($arch)..."
    if [[ -r "/Library/Objective-See/LuLu/preferences.plist" ]] && \
       plutil -extract allowLocalHost raw "/Library/Objective-See/LuLu/preferences.plist" 2>/dev/null | grep -qi "^false$"; then
      echo "    ℹ️  LuLu allowLocalHost=false detected: if a LuLu alert pops up for $app_bundle connecting to 127.0.0.1, click Allow and re-run if T3 timed out waiting."
    fi
    "$bin_path" --self-test
    "$bin_path" --test-fast-watchdog
    "$bin_path" --test-gate-cutoff
    "$bin_path" --test-lifecycle
  elif [[ "$arch" == "x86_64" && "$HAS_ROSETTA" -eq 1 ]]; then
    echo "==> Running full isolated self-test suite under Rosetta 2 ($arch)..."
    arch -x86_64 "$bin_path" --self-test
    arch -x86_64 "$bin_path" --test-fast-watchdog
    arch -x86_64 "$bin_path" --test-gate-cutoff
    arch -x86_64 "$bin_path" --test-lifecycle
  else
    echo "==> Skipping runtime self-test for cross-arch $arch (no Rosetta on host)."
  fi

  echo "==> Creating DMG installer: $dmg_name ..."
  mkdir -p "$dmg_stage"
  cp -a "$app_bundle" "$dmg_stage/"
  ln -s /Applications "$dmg_stage/Applications"
  write_dmg_readme "$dmg_stage/安装与首次打开说明.txt" "$arch_label"

  hdiutil create \
    -volname "Claude Airlock v${VERSION} (${arch})" \
    -srcfolder "$dmg_stage" \
    -ov \
    -format UDZO \
    -imagekey zlib-level=9 \
    "$dmg_path"

  echo "==> Verifying DMG integrity ($dmg_name)..."
  hdiutil verify "$dmg_path"
}

build_and_package_arch "arm64" "Apple Silicon (M1 / M2 / M3 / M4)"
build_and_package_arch "x86_64" "Intel Mac (x86_64)"

echo ""
echo "==> Generating SHA256SUMS.txt ..."
(
  cd "$DIST_DIR"
  shasum -a 256 Claude-Airlock-"${VERSION}"-macOS-*.dmg > SHA256SUMS.txt
)

rm -rf "$STAGING_ROOT"

echo ""
echo "✅ Release artifacts ready in: $DIST_DIR"
ls -lh "$DIST_DIR"
cat "$DIST_DIR/SHA256SUMS.txt"
