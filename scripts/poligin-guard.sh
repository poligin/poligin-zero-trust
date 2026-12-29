#!/usr/bin/env bash
# Poligin Zero-Trust PreToolUse Hook for GitHub Copilot (VS Code, Copilot CLI, Coding Agent)
# Website: https://www.poligin.com | GitHub: https://github.com/poligin/poligin-zero-trust
#
# Dual-Mode Execution:
# - Default (Standalone Local Mode): Evaluates workspace .poligin/policy.json + Zero-Trust
#   baseline guardrails locally with ZERO network calls (allows normal coding, prompts "ask"
#   before modifying secrets/CI workflows or running destructive CLI commands).
# - Enterprise Gateway Mode (when POLIGIN_GATEWAY_URL is set): Evaluates Okta / Entra ID RBAC,
#   intent risk, and HITL policies via your Poligin MCP Gateway with strict data minimization.

set -uo pipefail

if [[ "${POLIGIN_MODE:-}" == "off" ]]; then
  cat >/dev/null || true
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"Poligin hook disabled (POLIGIN_MODE=off)"}}\n'
  exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

is_fail_closed() {
  local val="${POLIGIN_FAIL_OPEN:-true}"
  val="$(printf '%s' "${val}" | tr '[:upper:]' '[:lower:]')"
  [[ "${val}" == "false" || "${val}" == "0" || "${val}" == "no" ]]
}

if ! command -v python3 >/dev/null 2>&1; then
  cat >/dev/null || true
  if is_fail_closed; then
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Poligin hook requires python3 when POLIGIN_FAIL_OPEN=false"}}\n'
  else
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"Poligin hook skipped: python3 not found (POLIGIN_FAIL_OPEN=true)"}}\n'
  fi
  exit 0
fi

exec python3 "${SCRIPT_DIR}/poligin_guard.py"
