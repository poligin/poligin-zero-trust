---
name: poligin-governance
description: 'Author, validate, simulate, and troubleshoot stateful Poligin Zero-Trust policies (.poligin/policy.json), multi-turn session taints, blast-radius budgets, and optional Enterprise Poligin MCP Gateway rules.'
---

# Poligin Zero-Trust Governance Skill

**[Poligin](https://www.poligin.com)** ([github.com/poligin/poligin-zero-trust](https://github.com/poligin/poligin-zero-trust)) enforces **stateful Zero-Trust `preToolUse` governance** and **MCP explainability** for GitHub Copilot:
1. **Standalone Local Mode (Default — Offline):** Evaluates `.poligin/policy.json`, multi-turn session taint propagation (`SECRET`, `PII`, `FINANCIAL`), cumulative blast-radius budgets, cross-platform workspace paths, and unpacked shell command chains locally with zero network calls.
2. **Enterprise Gateway Mode (Opt-In via `POLIGIN_GATEWAY_URL`):** Connects to a self-hosted Poligin MCP Gateway for centralized Okta OIDC / OIN, Microsoft Entra ID group verification, A2A passports, and Slack/Teams HITL approvals.

---

## 1. Built-In MCP Tools (`poligin-zero-trust` stdio server)

Use these tools directly in GitHub Copilot without starting any external container (workspace root is auto-detected via MCP `roots/list` or `cwd`, or pass `workspace_dir` explicitly):

- **`poligin_init_policy`** (`preset`: `"standard"` | `"strict"` | `"finance-readonly"`, `write_to_workspace?`, `workspace_dir?`): Generate a validated `.poligin/policy.json` in the repository workspace.
- **`poligin_validate_policy`** (`policy_json`): Validate rule IDs, priorities, conflict `strategy` (`first_match`, `deny_overrides`, `all_allow`), effects (`allow`, `deny`, `ask`), and AST `condition` syntax.
- **`poligin_check_access`** (`action`, `resource`, `command?`, `roles?`, `groups?`, `workspace_dir?`): Check whether a file operation or chained shell command is allowed, denied, or requires confirmation.
- **`poligin_explain_denial`** (`action`, `resource`, `command?`, `roles?`, `groups?`, `workspace_dir?`): Inspect normalized paths, unpacked shell sub-operations, active session taints, blast score, and full rule trace.
- **`poligin_session_status`** (`session_id?`, `workspace_dir?`): View active multi-turn session taints, taint source files, cumulative blast-radius usage, and SHA-384 audit chain integrity.
- **`poligin_reset_session`** (`session_id?`, `workspace_dir?`): Clear session taints and reset the cumulative blast-radius counter after human review.

---

## 2. Authoring Stateful `.poligin/policy.json` Rules

```json
{
  "version": "1.1",
  "strategy": "deny_overrides",
  "default_effect": "allow",
  "include_baseline": true,
  "max_blast_radius": 80,
  "blast_exceeded_effect": "ask",
  "rules": [
    {
      "id": "deny-secret-exfiltration",
      "name": "Block outbound network sinks once session holds SECRET taint",
      "priority": 320,
      "effect": "deny",
      "actions": ["execute_command", "web_fetch"],
      "resources": ["shell:curl", "shell:wget", "shell:scp", "https://*"],
      "condition": "is_exfil_sink and 'SECRET' in session_taints",
      "reason": "Outbound exfiltration sink blocked after reading secret material."
    },
    {
      "id": "deny-finance-writes",
      "name": "Read-only financial records",
      "priority": 260,
      "effect": "deny",
      "roles": ["*"],
      "groups": ["okta-finance", "*"],
      "actions": ["write_file", "delete_file"],
      "resources": ["financial/**", "*payroll*"],
      "reason": "Financial records are read-only for AI coding agents."
    }
  ]
}
```

### Key Authoring Guidelines
- **Workspace-Relative Globs:** Copilot's absolute POSIX and Windows paths are normalized relative to the workspace root before matching, so `src/**`, `deploy/production/**`, and `.github/workflows/**` match across macOS, Linux, and Windows. Use `condition: "outside_workspace"` to govern paths escaping the repository.
- **Chained Shell Unpacking:** Shell commands (`cd deploy/production && rm -rf app.yaml` or `echo x > .env`) are decomposed into constituent `execute_command` (`shell:<exe>`), `read_file`, `write_file`, and `delete_file` operations and combined with strict `deny > ask > allow` precedence.
- **AST Condition Variables:** Rules can reference `session_taints`, `blast_radius`, `outside_workspace`, `is_exfil_sink`, `encoded_payload_detected`, `roles`, `groups`, `action`, and `resource` plus helpers `len()`, `lower()`, `startswith()`, `endswith()`, `contains()`, and `intersects()`.
