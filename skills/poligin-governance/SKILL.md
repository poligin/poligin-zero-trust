---
name: poligin-governance
description: 'Author, validate, simulate, and troubleshoot Poligin Zero-Trust policies (.poligin/policy.json), preToolUse guardrails, and optional Enterprise Poligin MCP Gateway rules.'
---

# Poligin Zero-Trust Governance Skill

**[Poligin](https://www.poligin.com)** ([github.com/poligin/poligin-zero-trust](https://github.com/poligin/poligin-zero-trust)) provides deterministic **Zero-Trust `preToolUse` guardrails** and **MCP policy explainability** in two modes:
1. **Standalone Local Mode (Default — Offline):** Evaluates `.poligin/policy.json` and built-in Zero-Trust baseline guardrails locally with zero external services.
2. **Enterprise Gateway Mode (Opt-In via `POLIGIN_GATEWAY_URL`):** Connects to a self-hosted Poligin MCP Gateway for Okta OIDC / OIN, Microsoft Entra ID group verification, toxic-flow taint tracking, and Human-in-the-Loop (HITL) approvals.

---

## 1. Built-In MCP Tools (`poligin-zero-trust` stdio server)

Use these tools directly in GitHub Copilot without starting any external container:

- **`poligin_init_policy`** (`preset`: `"standard"` | `"strict"` | `"finance-readonly"`, `write_to_workspace?`): Generate a validated `.poligin/policy.json` template for the current repository.
- **`poligin_validate_policy`** (`policy_json`): Validate rule IDs, priorities, effects (`allow`, `deny`, `ask`), and glob patterns before saving `.poligin/policy.json`.
- **`poligin_check_access`** (`action`, `resource`, `roles?`, `groups?`): Check whether an operation (`read_file`, `write_file`, `execute_command`) is allowed, denied, or requires confirmation.
- **`poligin_explain_denial`** (`action`, `resource`, `roles?`, `groups?`): Inspect the full priority-ordered rule evaluation trace showing which rules were skipped and which rule matched.

---

## 2. Authoring `.poligin/policy.json` Rules

Rules are evaluated in **descending `priority` order** (`first_match` strategy):

```json
{
  "version": "1.0",
  "strategy": "first_match",
  "default_effect": "allow",
  "include_baseline": true,
  "rules": [
    {
      "id": "deny-finance-writes",
      "name": "Read-only financial records",
      "priority": 250,
      "effect": "deny",
      "roles": ["*"],
      "groups": ["okta-finance", "*"],
      "actions": ["write_file", "delete_file", "execute_command"],
      "resources": ["financial/*", "*payroll*"],
      "reason": "Financial records are read-only for AI coding agents."
    }
  ]
}
```

### Key Authoring Guidelines
- **Normalized Actions:** File reads normalize to `read_file`; file edits/creates normalize to `write_file`; terminal invocations normalize to `execute_command` with resource `shell:<executable>` (for example `shell:terraform`, `shell:git`).
- **Priority Ordering:** Place specific `deny` and `ask` rules at priorities `> 200` so they evaluate before general `allow` rules (`10`–`150`).
- **Role & Group Matching:** When a rule specifies both `roles` and `groups`, **both** must match. Use `["*"]` for any dimension you do not intend to restrict.
