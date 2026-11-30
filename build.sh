#!/bin/zsh
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEFAULT_VERSION="0.0.1"
if [[ -f "$PROJECT_DIR/VERSION" ]]; then
  DEFAULT_VERSION="$(tr -d '[:space:]' < "$PROJECT_DIR/VERSION")"
fi

ARCH="$(uname -m)"
APP_VERSION="$DEFAULT_VERSION"
BUILD_DIR="$PROJECT_DIR/build"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      ARCH="${2:-}"
      shift 2
      ;;
    --version)
      APP_VERSION="${2:-}"
      shift 2
      ;;
    --out-dir)
      BUILD_DIR="${2:-}"
      shift 2
      ;;
    -h|--help)
      cat <<'USAGE'
Usage: ./build.sh [--arch arm64|x86_64] [--version X.Y.Z] [--out-dir DIR]

Compiles Claude Airlock as a zero-dependency native SwiftUI macOS app targeting macOS 13.0+.
USAGE
      exit 0
      ;;
    *)
      echo "Unknown option: $1 (use --help for usage)" >&2
      exit 1
      ;;
  esac
done

case "$ARCH" in
  arm64|x86_64) ;;
  *)
    echo "Error: Unsupported architecture '$ARCH' (expected arm64 or x86_64)." >&2
    exit 1
    ;;
esac

APP_NAME="Claude 安全启动.app"
APP_BUNDLE="$BUILD_DIR/$APP_NAME"
BIN_NAME="claude-guard"
SDK_PATH="$(xcrun --show-sdk-path)"
TARGET_TRIPLE="${ARCH}-apple-macosx13.0"

# Derive numeric CFBundleVersion from semver (e.g. 0.0.1 -> 1, 1.2.3 -> 10203)
BUILD_NUM="$(echo "$APP_VERSION" | awk -F. '{ printf "%d", ($1+0)*10000 + ($2+0)*100 + ($3+0) }')"
[[ -z "$BUILD_NUM" || "$BUILD_NUM" -le 0 ]] && BUILD_NUM="1"

echo "==> Cleaning build directory ($BUILD_DIR)..."
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

echo "==> Compiling native SwiftUI binary ($BIN_NAME | $TARGET_TRIPLE | v$APP_VERSION)..."
swiftc \
  -O \
  -parse-as-library \
  -target "$TARGET_TRIPLE" \
  -sdk "$SDK_PATH" \
  -framework AppKit \
  -framework SwiftUI \
  -framework Foundation \
  -framework Network \
  -framework SystemConfiguration \
  -framework UserNotifications \
  -o "$APP_BUNDLE/Contents/MacOS/$BIN_NAME" \
  "$PROJECT_DIR/Sources/Models.swift" \
  "$PROJECT_DIR/Sources/Logger.swift" \
  "$PROJECT_DIR/Sources/ShellHelper.swift" \
  "$PROJECT_DIR/Sources/LocalGateProxy.swift" \
  "$PROJECT_DIR/Sources/ClashDetector.swift" \
  "$PROJECT_DIR/Sources/CheckEngine.swift" \
  "$PROJECT_DIR/Sources/ProcessGuard.swift" \
  "$PROJECT_DIR/Sources/ContentView.swift" \
  "$PROJECT_DIR/Sources/ClaudeGuardApp.swift"

echo "==> Writing Info.plist (v$APP_VERSION / build $BUILD_NUM)..."
cat > "$APP_BUNDLE/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleDisplayName</key>
    <string>Claude 安全启动</string>
    <key>CFBundleExecutable</key>
    <string>claude-guard</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>local.claude-guard.app</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Claude 安全启动</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${APP_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${BUILD_NUM}</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <string>YES</string>
</dict>
</plist>
PLIST

if [[ -f "$PROJECT_DIR/Resources/AppIcon.icns" ]]; then
  cp "$PROJECT_DIR/Resources/AppIcon.icns" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi
if [[ -f "$PROJECT_DIR/Resources/AppIconMark.png" ]]; then
  cp "$PROJECT_DIR/Resources/AppIconMark.png" "$APP_BUNDLE/Contents/Resources/AppIconMark.png"
fi

echo "==> Ad-hoc code signing ($ARCH)..."
codesign --force --deep --sign - "$APP_BUNDLE"

echo "==> Built successfully: $APP_BUNDLE ($ARCH, v$APP_VERSION)"
