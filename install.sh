#!/bin/zsh
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_NAME="Claude护盾.app"
BUILD_APP="$PROJECT_DIR/build/$APP_NAME"
INSTALL_DIR="$HOME/Applications"
TARGET_APP="$INSTALL_DIR/$APP_NAME"
BIN_PATH="$BUILD_APP/Contents/MacOS/claude-guard"

RUN_TESTS=1
OPEN_AFTER=1
DRY_RUN=0
INSTALL_SHELL_GUARD=0

for arg in "$@"; do
  case "$arg" in
    --skip-tests) RUN_TESTS=0 ;;
    --no-open) OPEN_AFTER=0 ;;
    --dry-run) DRY_RUN=1 ;;
    --install-shell-guard) INSTALL_SHELL_GUARD=1 ;;
    -h|--help)
      cat <<'USAGE'
Usage: ./install.sh [options]

One-command build, isolated verification, and installation for Claude Airlock.

Options:
  --skip-tests           Skip the isolated self-test suite after compiling
  --no-open              Install to ~/Applications without launching the app
  --dry-run              Compile and run self-tests only; do not modify ~/Applications
  --install-shell-guard  Also install the `claude()` anti-bypass guard into ~/.zshrc
  -h, --help             Show this help message
USAGE
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (use --help for usage)" >&2
      exit 1
      ;;
  esac
done

echo "==> [1/4] Checking macOS & Swift toolchain..."
if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: Claude Airlock requires macOS 13.0 or later." >&2
  exit 1
fi

MACOS_MAJOR="$(sw_vers -productVersion | awk -F. '{print $1}')"
if [[ -n "$MACOS_MAJOR" && "$MACOS_MAJOR" -lt 13 ]]; then
  echo "Error: macOS 13.0+ is required (detected $(sw_vers -productVersion))." >&2
  exit 1
fi

if ! command -v swiftc >/dev/null 2>&1; then
  echo "Error: Xcode Command Line Tools (swiftc) not found." >&2
  echo "Please install them first by running:" >&2
  echo "  xcode-select --install" >&2
  exit 1
fi

echo "==> [2/4] Building native SwiftUI app..."
chmod +x "$PROJECT_DIR/build.sh"
"$PROJECT_DIR/build.sh"

echo "==> Verifying ad-hoc code signature..."
codesign --verify --deep --strict "$BUILD_APP"

if [[ "$RUN_TESTS" -eq 1 ]]; then
  echo "==> [3/4] Running isolated self-test suite (0 outbound / 0 live writes)..."
  if [[ -r "/Library/Objective-See/LuLu/preferences.plist" ]] && \
     plutil -extract allowLocalHost raw "/Library/Objective-See/LuLu/preferences.plist" 2>/dev/null | grep -qi "^false$"; then
    echo "    ℹ️  Detected LuLu strict localhost mode (allowLocalHost=false)."
    echo "       If LuLu prompts for './build/Claude护盾.app' connecting to 127.0.0.1 during loopback tests, click Allow (or re-run with --skip-tests after allowing)."
  fi
  "$BIN_PATH" --self-test
  "$BIN_PATH" --test-fast-watchdog
  "$BIN_PATH" --test-gate-cutoff
  "$BIN_PATH" --test-lifecycle
else
  echo "==> [3/4] Skipping self-tests (--skip-tests)."
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo ""
  echo "✅ Dry run completed. Built app is ready at:"
  echo "   $BUILD_APP"
  exit 0
fi

echo "==> [4/4] Installing to $TARGET_APP..."
if pgrep -f "(Claude护盾|Claude 安全启动)\.app/Contents/MacOS/claude-guard" >/dev/null 2>&1; then
  echo ""
  echo "⚠️  Detected a running instance of Claude护盾.app (or legacy Claude 安全启动.app)."
  echo "   To avoid interrupting active guarded Claude sessions, please close"
  echo "   your guarded Claude windows and quit the running app first, then re-run:"
  echo "     ./install.sh --skip-tests"
  echo ""
  echo "   (Your compiled app is already ready at: $BUILD_APP)"
  exit 2
fi

mkdir -p "$INSTALL_DIR"
rm -rf "$TARGET_APP"
cp -R "$BUILD_APP" "$TARGET_APP"

if [[ "$INSTALL_SHELL_GUARD" -eq 1 ]]; then
  echo "==> Installing Claude Airlock shell guard into ~/.zshrc ..."
  chmod +x "$PROJECT_DIR/scripts/install-shell-guard.sh"
  "$PROJECT_DIR/scripts/install-shell-guard.sh"
fi

echo ""
echo "✅ Claude Airlock installed to: $TARGET_APP"
echo ""
echo "Next steps (takes ~30 seconds):"
echo "  1. Open Settings (⌘,) → click '读取当前代理出口' to auto-fill your Clash exit IP & country."
echo "  2. Check one or more trusted Clash subscriptions in the allowlist and click '保存并重新检测'."
echo "  3. (Recommended) Configure LuLu kernel firewall with Allow Localhost = False (strict 17897):"
echo "       ./scripts/print-lulu-paths.sh"
echo "  4. (Recommended) Guard terminal shells against bare 127.0.0.1:7897 claude launches:"
echo "       ./scripts/install-shell-guard.sh"
echo ""

if [[ "$OPEN_AFTER" -eq 1 ]]; then
  echo "==> Launching Claude护盾.app..."
  open -a "$TARGET_APP"
fi
