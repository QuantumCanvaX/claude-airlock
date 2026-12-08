#!/bin/zsh
# Pure read-only helper that prints personalized LuLu 4.5+ rule paths for your Mac.
# Never modifies LuLu, system files, or any running process.
set -euo pipefail

HOME_DIR="$HOME"
CLAUDE_APP="/Applications/Claude.app"
CLAUDE_HELPER="$CLAUDE_APP/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"
SHIPIT="$CLAUDE_APP/Contents/Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt"
CLI_VERSIONS_DIR="$HOME_DIR/.local/share/claude/versions"
DESKTOP_CLI_DIR="$HOME_DIR/Library/Application Support/Claude/claude-code"

LATEST_CLI_BIN=""
if [[ -d "$CLI_VERSIONS_DIR" ]]; then
  LATEST_CLI_BIN="$(find "$CLI_VERSIONS_DIR" -maxdepth 1 -type f 2>/dev/null | sort -V | tail -n 1 || true)"
fi
if [[ -z "$LATEST_CLI_BIN" ]]; then
  for cand in "$HOME_DIR/.local/bin/claude" "/opt/homebrew/bin/claude" "/usr/local/bin/claude"; do
    if [[ -e "$cand" ]]; then
      LATEST_CLI_BIN="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$cand" 2>/dev/null || echo "$cand")"
      break
    fi
  done
fi

status_tag() {
  if [[ -e "$1" ]]; then
    echo "FOUND"
  else
    echo "NOT FOUND (optional if unused)"
  fi
}

echo "================================================================================"
echo " LuLu 4.5+ 防火墙 — 本机 6 组 11 条规则精确路径（只读生成，直接复制粘贴）"
echo "================================================================================"
echo ""
echo "操作步骤："
echo "  1. 先给「Claude护盾」添加下方 [组 0] 放行规则（否则关闭 Allow Localhost 后 Claude护盾访问 7897 会弹窗）"
echo "  2. 打开菜单栏 LuLu -> Settings/Preferences，取消勾选 Allow Localhost（设为 False，真锁死 17897！）"
echo "  3. 打开菜单栏 LuLu -> Rules...，搜索 claude，删除自动生成的宽泛 Allow *:* 规则"
echo "  4. 点击左下角 + (Add Rule)，粘贴下方 Program path（或点 Browse 后按 ⌘⇧G 粘贴）"
echo "  5. 对每组分别添加 Allow 127.0.0.1:17897 与 Block *:*（ShipIt 仅添加 Block *:*）"
echo ""

GUARD_APP_USER="$HOME_DIR/Applications/Claude护盾.app"
GUARD_APP_SYS="/Applications/Claude护盾.app"
if [[ -e "$GUARD_APP_SYS" && ! -e "$GUARD_APP_USER" ]]; then
  GUARD_APP="$GUARD_APP_SYS"
else
  GUARD_APP="$GUARD_APP_USER"
fi
echo "[组 0] Claude护盾（关闭 Allow Localhost 前必配！）— $(status_tag "$GUARD_APP")"
echo "  Program path : $GUARD_APP"
echo "  Rule 0       : Allow  127.0.0.1 : *"
echo "                 （或拆成两条：Allow 127.0.0.1:7897 与 Allow 127.0.0.1:53）"
if [[ -e "$GUARD_APP_SYS" && -e "$GUARD_APP_USER" ]]; then
  echo "  备选路径     : $GUARD_APP_SYS（检测到两个安装目录，请按实际运行路径放行）"
fi
echo ""

echo "[组 1] 桌面端主进程 — $(status_tag "$CLAUDE_APP")"
echo "  Program path : $CLAUDE_APP"
echo "  Rule 1       : Allow  127.0.0.1 : 17897"
echo "  Rule 2       : Block  *         : *"
echo ""

echo "[组 2] 桌面端 Helper — $(status_tag "$CLAUDE_HELPER")"
echo "  Program path : $CLAUDE_HELPER"
echo "  Rule 3       : Allow  127.0.0.1 : 17897"
echo "  Rule 4       : Block  *         : *"
echo ""

echo "[组 3] 静默自动更新器 ShipIt（仅拦截不放行！）— $(status_tag "$SHIPIT")"
echo "  Program path : $SHIPIT"
echo "  Rule 5       : Block  *         : *"
echo ""

if [[ -n "$LATEST_CLI_BIN" ]]; then
  echo "[组 4] Claude Code 签名组（跨版本永久通杀终端/桌面内嵌/IDE 扩展）— FOUND"
  echo "  Program path : $LATEST_CLI_BIN"
else
  echo "[组 4] Claude Code 签名组 — NOT FOUND (install Claude Code CLI first)"
  echo "  Program path : $CLI_VERSIONS_DIR/<installed-version>"
fi
echo "  Rule 6       : Allow  127.0.0.1 : 17897"
echo "  Rule 7       : Block  *         : *"
echo ""

echo "[组 5] 终端 CLI 目录级双保险 — $(status_tag "$CLI_VERSIONS_DIR")"
echo "  Program path : $CLI_VERSIONS_DIR"
echo "  Rule 8       : Allow  127.0.0.1 : 17897"
echo "  Rule 9       : Block  *         : *"
echo ""

echo "[组 6] 桌面内嵌 CLI 目录级双保险 — $(status_tag "$DESKTOP_CLI_DIR")"
echo "  Program path : $DESKTOP_CLI_DIR"
echo "  Rule 10      : Allow  127.0.0.1 : 17897"
echo "  Rule 11      : Block  *         : *"
echo ""
echo "提示：详细原理与 Allow Localhost 两种模式说明见 docs/LULU-RULES.md"
