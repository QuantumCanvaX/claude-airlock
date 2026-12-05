#!/bin/zsh
# Idempotent installer for the Claude Airlock shell guard (~/.zshrc / ~/.bashrc).
# Blocks accidental direct `claude` execution over bare 127.0.0.1:7897 proxy exports,
# while leaving HTTP_PROXY/HTTPS_PROXY untouched for git, curl, brew, and other CLI tools.
set -euo pipefail

BEGIN_MARKER="# >>> Claude Airlock shell guard >>>"
END_MARKER="# <<< Claude Airlock shell guard <<<"

DRY_RUN=0
UNINSTALL=0
TARGET_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --rc)
      TARGET_FILE="${2:-}"
      shift 2
      ;;
    -h|--help)
      cat <<'USAGE'
Usage: ./scripts/install-shell-guard.sh [--rc PATH] [--dry-run] [--uninstall]

Installs a shell guard function `claude()` into ~/.zshrc (or specified rc file) so direct
terminal invocations of `claude` over bare 127.0.0.1:7897 are refused unless launched by
Claude Airlock (CLAUDE_AIRLOCK_GUARDED=1 + HTTPS_PROXY=http://127.0.0.1:17897).

Options:
  --rc PATH      Target shell rc file (default: ~/.zshrc)
  --dry-run      Preview changes without modifying the rc file
  --uninstall    Remove the Claude Airlock shell guard block
  -h, --help     Show this help message
USAGE
      exit 0
      ;;
    *)
      echo "Unknown option: $1 (use --help for usage)" >&2
      exit 1
      ;;
  esac
done

if [[ -z "$TARGET_FILE" ]]; then
  TARGET_FILE="$HOME/.zshrc"
fi

GUARD_BLOCK="$(cat <<'BLOCK'
# >>> Claude Airlock shell guard >>>
# Prevent accidental direct `claude` CLI launch over bare 127.0.0.1:7897.
# Only allows execution when launched through 「Claude 安全启动」 with 127.0.0.1:17897 gate active.
claude() {
  if [[ "${CLAUDE_AIRLOCK_GUARDED:-}" != "1" || "${HTTPS_PROXY:-}" != "http://127.0.0.1:17897" ]]; then
    printf '\n' >&2
    printf '❌ [Claude 安全启动] 已拦截终端直接运行 claude（禁止绕过 17897 门禁直走裸 7897）！\n' >&2
    printf '   当前代理环境变量：HTTPS_PROXY=%s\n' "${HTTPS_PROXY:-<unset>}" >&2
    printf '   正确用法：打开「Claude 安全启动」→ 切到「Claude Code 终端」→ 点击「安全打开」。\n\n' >&2
    return 126
  fi
  DISABLE_AUTOUPDATER=1 command claude "$@"
}
# <<< Claude Airlock shell guard <<<
BLOCK
)"

if [[ "$DRY_RUN" -eq 1 ]]; then
  if [[ "$UNINSTALL" -eq 1 ]]; then
    echo "[dry-run] Would remove Claude Airlock shell guard block from: $TARGET_FILE"
  else
    echo "[dry-run] Would install/update Claude Airlock shell guard block in: $TARGET_FILE"
    echo ""
    echo "$GUARD_BLOCK"
  fi
  exit 0
fi

mkdir -p "$(dirname "$TARGET_FILE")"
[[ -f "$TARGET_FILE" ]] || touch "$TARGET_FILE"

python3 - "$TARGET_FILE" "$BEGIN_MARKER" "$END_MARKER" "$UNINSTALL" "$GUARD_BLOCK" <<'PY'
import sys, os

path, begin, end, uninstall_flag, block = sys.argv[1:6]
uninstall = (uninstall_flag == "1")

with open(path, "r", encoding="utf-8") as f:
    text = f.read()

start = text.find(begin)
stop = text.find(end)

if start != -1 and stop != -1 and stop >= start:
    after = stop + len(end)
    if after < len(text) and text[after] == "\n":
        after += 1
    before = text[:start].rstrip("\n")
    rest = text[after:].lstrip("\n")
    if uninstall:
        new_text = (before + ("\n\n" + rest if rest else "\n")) if before else rest
    else:
        parts = [p for p in [before, block, rest.rstrip("\n")] if p]
        new_text = "\n\n".join(parts) + "\n"
else:
    if uninstall:
        print(f"No Claude Airlock shell guard block found in {path}.")
        sys.exit(0)
    base = text.rstrip("\n")
    new_text = (base + "\n\n" if base else "") + block + "\n"

tmp = f"{path}.claude-airlock.tmp.{os.getpid()}"
with open(tmp, "w", encoding="utf-8") as f:
    f.write(new_text)
os.replace(tmp, path)
PY

if [[ "$UNINSTALL" -eq 1 ]]; then
  echo "✅ Removed Claude Airlock shell guard from: $TARGET_FILE"
else
  echo "✅ Installed Claude Airlock shell guard into: $TARGET_FILE"
  echo "   Run 'source $TARGET_FILE' (or open a new terminal) to activate."
fi
