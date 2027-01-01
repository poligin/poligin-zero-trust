#!/usr/bin/env bash
# Poligin Zero-Trust PreToolUse Hook for GitHub Copilot (Copilot CLI, VS Code, Coding Agent)
# Website: https://www.poligin.com | GitHub: https://github.com/poligin/poligin-zero-trust

set -uo pipefail

if [[ "${POLIGIN_MODE:-}" == "off" ]]; then
  cat >/dev/null || true
  printf '{"permissionDecision":"allow","permissionDecisionReason":"Poligin hook disabled (POLIGIN_MODE=off)"}\n'
  exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

is_fail_closed() {
  local val="${POLIGIN_FAIL_OPEN:-true}"
  val="$(printf '%s' "${val}" | tr '[:upper:]' '[:lower:]')"
  [[ "${val}" == "false" || "${val}" == "0" || "${val}" == "no" ]]
}

if command -v python3 >/dev/null 2>&1; then
  exec python3 "${SCRIPT_DIR}/poligin_guard.py"
fi

if command -v python >/dev/null 2>&1; then
  exec python "${SCRIPT_DIR}/poligin_guard.py"
fi

cat >/dev/null || true
if is_fail_closed; then
  printf '{"permissionDecision":"deny","permissionDecisionReason":"Poligin hook requires python3 when POLIGIN_FAIL_OPEN=false"}\n'
else
  printf '{"permissionDecision":"allow","permissionDecisionReason":"Poligin hook skipped: python3 not found (POLIGIN_FAIL_OPEN=true)"}\n'
fi
exit 0
