#!/usr/bin/env bash
# Single-file /security-review Skill installer (zero dependencies).
# Works both from a local clone and via:
#   curl -fsSL https://raw.githubusercontent.com/ViryaZheng/security-review/main/install.sh | bash

set -euo pipefail

RAW_URL="https://raw.githubusercontent.com/ViryaZheng/security-review/main/skills/security-review/SKILL.md"
TARGET="all"
DRY_RUN=false

usage() {
  cat <<'EOF'
Usage: install.sh [--target all|claude|agents] [--dry-run]

Installs the single-file /security-review Skill.

Targets:
  all     ~/.claude/skills/security-review and ~/.agents/skills/security-review (default)
  claude  ~/.claude/skills/security-review/SKILL.md
  agents  ~/.agents/skills/security-review/SKILL.md

Options:
  --dry-run   Print planned install paths without writing files
  -h, --help  Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      [[ $# -ge 2 ]] || { echo "error: --target requires a value" >&2; exit 2; }
      TARGET="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

TMP_SKILL=""
cleanup() {
  if [[ -n "$TMP_SKILL" && -f "$TMP_SKILL" ]]; then
    rm -f "$TMP_SKILL"
  fi
}
trap cleanup EXIT

resolve_source() {
  local script_path="${BASH_SOURCE[0]:-}"
  if [[ -n "$script_path" && -f "$script_path" ]]; then
    local script_dir
    script_dir="$(cd "$(dirname "$script_path")" && pwd)"
    if [[ -f "$script_dir/skills/security-review/SKILL.md" ]]; then
      echo "$script_dir/skills/security-review/SKILL.md"
      return 0
    fi
  fi
  TMP_SKILL="$(mktemp)"
  curl -fsSL "$RAW_URL" -o "$TMP_SKILL"
  echo "$TMP_SKILL"
}

SRC_FILE=""
if [[ "$DRY_RUN" != "true" ]]; then
  SRC_FILE="$(resolve_source)"
fi

install_to() {
  local dst="$1"
  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] install SKILL.md -> $dst"
    return 0
  fi
  mkdir -p "$(dirname "$dst")"
  cp "$SRC_FILE" "$dst"
  echo "[installed] $dst"
}

case "$TARGET" in
  claude) install_to "$HOME/.claude/skills/security-review/SKILL.md" ;;
  agents) install_to "$HOME/.agents/skills/security-review/SKILL.md" ;;
  all)
    install_to "$HOME/.claude/skills/security-review/SKILL.md"
    install_to "$HOME/.agents/skills/security-review/SKILL.md"
    ;;
  *)
    echo "error: unsupported target '$TARGET' (expected: all|claude|agents)" >&2
    exit 2
    ;;
esac

echo ""
echo "Done. Usage:"
echo "  - Claude Code / Cursor: /security-review (optional: /security-review src/auth/)"
echo "  - OpenAI Codex:         \$security-review"
