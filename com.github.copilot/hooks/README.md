---
name: 'Poligin Zero-Trust PreToolUse Hook'
description: 'Stateful multi-turn preToolUse governance hook for GitHub Copilot with session taint exfiltration defense, cumulative blast-radius budgets, chained/encoded shell analysis, and cross-platform path normalization.'
tags: ['security', 'zero-trust', 'preToolUse', 'taint-tracking', 'mcp-governance']
---

# Poligin Zero-Trust `preToolUse` Hook

Stateful GitHub Copilot `preToolUse` governance hook powered by **[Poligin](https://www.poligin.com)** ([https://github.com/poligin/poligin-zero-trust](https://github.com/poligin/poligin-zero-trust)).

Emits GitHub Copilot's documented top-level JSON decision schema:

```json
{
  "permissionDecision": "deny",
  "permissionDecisionReason": "[Poligin Local:deny-tainted-secret-exfiltration] ..."
}
```

## Capabilities Beyond Stateless Regex Hooks

1. **Workspace-Relative Path Normalization (POSIX & Windows):** Normalizes absolute paths sent by Copilot's file tools against the hook event's `cwd` (`/repo/deploy/production/k8s.yaml` and `C:\repo\.github\workflows\ci.yml` resolve cleanly against relative `.poligin/policy.json` globs) and flags `outside_workspace` escapes.
2. **Chained, Subshell & Encoded Command Unpacking:** Evaluates every command and file redirection across `&&`, `||`, `;`, `|`, `$(...)`, backticks, `xargs`, `find -exec`, `bash -c`, Base64 decode pipes, and PowerShell `-EncodedCommand` using strict `deny > ask > allow` precedence (tracking `cd <dir>` across chained segments).
3. **Multi-Turn Session Taint Tracking:** Tags the session when sensitive files (`.env*`, keys, financial/PII data) are read and intercepts subsequent outbound upload/network sinks (`curl`, `wget`, `scp`, `nc`, `gh`).
4. **Cumulative Session Blast-Radius Budgets:** Tracks `blast_cost` across turns against `max_blast_radius` to stop runaway destructive loops.

## Data & Privacy Disclosure

- **When `POLIGIN_GATEWAY_URL` is unset (Default):** Zero network requests are made; all evaluation runs locally on your machine.
- **When `POLIGIN_GATEWAY_URL` is set (`POLIGIN_SEND_TOOL_ARGS=false` Default):** Raw file contents, diffs, and shell command flags/arguments are never sent—only normalized metadata (`action`, relative `resource` or `shell:<executable>`, `roles`, `groups`, and `"arguments": {}`).
