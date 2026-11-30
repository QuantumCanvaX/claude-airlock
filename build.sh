#!/bin/zsh
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$PROJECT_DIR/build"
APP_NAME="Claude 安全启动.app"
APP_BUNDLE="$BUILD_DIR/$APP_NAME"
BIN_NAME="claude-guard"

echo "==> Cleaning build directory..."
rm -rf "$BUILD_DIR"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

echo "==> Compiling native SwiftUI binary ($BIN_NAME)..."
swiftc \
  -O \
  -parse-as-library \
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

echo "==> Writing Info.plist..."
cat > "$APP_BUNDLE/Contents/Info.plist" <<'PLIST'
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
    <string>2.4.0</string>
    <key>CFBundleVersion</key>
    <string>240</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <string>YES</string>
</dict>
</plist>
PLIST

if [ -f "$PROJECT_DIR/Resources/AppIcon.icns" ]; then
  cp "$PROJECT_DIR/Resources/AppIcon.icns" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi
if [ -f "$PROJECT_DIR/Resources/AppIconMark.png" ]; then
  cp "$PROJECT_DIR/Resources/AppIconMark.png" "$APP_BUNDLE/Contents/Resources/AppIconMark.png"
fi

echo "==> Ad-hoc code signing..."
codesign --force --deep --sign - "$APP_BUNDLE"

echo "==> Built successfully: $APP_BUNDLE"
