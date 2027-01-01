# Poligin — Stateful Zero-Trust AI Agent & MCP Governance for GitHub Copilot

[![Poligin Website](https://img.shields.io/badge/Website-www.poligin.com-0ea5e9?style=flat-square)](https://www.poligin.com)
[![Poligin GitHub](https://img.shields.io/badge/GitHub-poligin%2Fpoligin--zero--trust-181717?style=flat-square&logo=github)](https://github.com/poligin/poligin-zero-trust)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square)](./LICENSE)

**[Poligin](https://www.poligin.com)** ([github.com/poligin](https://github.com/poligin)) brings **stateful multi-turn Zero-Trust governance** to GitHub Copilot (Copilot CLI, VS Code, and GitHub Coding Agent)—going beyond stateless single-turn command/path regex filters.

Every component runs **100% standalone and offline out of the box** (Python 3 standard library only—zero pip packages, Docker containers, or API keys required), and optionally bridges to an enterprise **[Poligin Zero-Trust MCP Gateway](https://www.poligin.com)** when `POLIGIN_GATEWAY_URL` is configured.

---

## How Poligin Differs from Built-In Copilot Rules & Stateless Regex Hooks

Static permission rules and single-turn regex hooks evaluate each tool call in isolation: if an agent is allowed to read `.env` to debug config, and allowed to run `curl` to test an API, a prompt-injected agent can read `.env` on Turn 1 and exfiltrate it externally on Turn 2 (the **"Lethal Trifecta"**).

Poligin solves stateful multi-turn agent risks locally:
1. **Multi-Turn Session Taint Tracking:** Reading sensitive files (`.env*`, `*.pem`, `*id_rsa*`, `financial/**`, `*payroll*`, or custom `add_taints` rules) is allowed locally while tagging the active session (`SECRET`, `FINANCIAL`, `PII`). If a tainted session subsequently invokes an outbound network/upload sink (`curl`, `wget`, `scp`, `nc`, `gh gist create`, `git push`), Poligin intercepts the exfiltration with exact source-file provenance.
2. **Cumulative Session Blast-Radius Budgets:** Assigns per-operation `blast_cost` weights against a session `max_blast_radius` ceiling—stopping runaway multi-turn loops before they mutate dozens of files or infrastructure targets.
3. **Full Shell Chain, Subshell, Redirection & Encoded Payload Analysis:** Unpacks `cd x && rm -rf y`, pipelines, `$(...)` / backticks, `xargs` / `find -exec`, shell file redirections (`echo ... > .env`), Base64-piped commands (`echo ... | base64 -d | sh`), and PowerShell `-EncodedCommand` payloads—combining sub-decisions via strict `deny > ask > allow` precedence.
4. **Cross-Platform Workspace Path Normalization:** Normalizes absolute POSIX (`/Users/dev/repo/deploy/production/app.yaml`) and Windows (`C:\repo\.github\workflows\ci.yml`) paths against Copilot's `cwd` workspace root, collapses `..` traversal, and flags `outside_workspace` escapes.
5. **ABAC Condition DSL & Conflict Strategies:** Supports `first_match`, `deny_overrides`, and `all_allow` strategies plus safe AST-parsed boolean conditions (no `eval()`) and SHA-384 hash-chained local audit logs.

---

## Included Components (Agent Plugins 1.0)

| Path | Component | Standalone Offline? | Purpose |
| :--- | :--- | :---: | :--- |
| `plugin.json` | **Plugin Manifest** | Yes | Agent Plugins v1.0.0 manifest (`copilot plugin install`) |
| `mcp.json` + `scripts/poligin_mcp_server.py` | **Local `stdio` MCP Server** | Yes | Exposes `poligin_check_access`, `poligin_explain_denial`, `poligin_session_status`, `poligin_reset_session`, `poligin_validate_policy`, and `poligin_init_policy` (resolving workspace via MCP `roots/list` + `cwd`) |
| `com.github.copilot/hooks/hooks.json` + `scripts/poligin-guard.{sh,ps1}` | **`preToolUse` Hook** | Yes | Emits top-level Copilot `permissionDecision` (`allow` / `ask` / `deny`) across multi-turn sessions with zero network calls |
| `skills/poligin-governance/SKILL.md` | **Agent Skill** | Yes | Guides Copilot in authoring `.poligin/policy.json` taint/blast/ABAC rules and tracing denials |
| `com.github.copilot/agents/poligin-policy-architect.agent.md` | **Custom Agent** | Yes | Zero-Trust AI Security & Policy Architect persona |

---

## Installation & Quickstart

Requirements: `python3` (3.9+, standard library only).

```bash
# Install directly from GitHub
copilot plugin install https://github.com/poligin/poligin-zero-trust

# Or from the Awesome Copilot marketplace
copilot plugin install poligin-zero-trust@awesome-copilot
```

---

## Authoring Workspace Policies (`.poligin/policy.json`)

Ask Copilot to run `poligin_init_policy` (`standard`, `strict`, or `finance-readonly`), or create `.poligin/policy.json` in your repository root:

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
      "id": "deny-tainted-exfiltration",
      "name": "Hard-deny outbound network sinks when session holds secrets or PII",
      "priority": 320,
      "effect": "deny",
      "actions": ["execute_command", "web_fetch"],
      "resources": ["shell:curl", "shell:wget", "shell:scp", "shell:nc", "https://*"],
      "condition": "is_exfil_sink and ('SECRET' in session_taints or 'PII' in session_taints)",
      "reason": "Blocked multi-turn exfiltration of sensitive session data."
    },
    {
      "id": "deny-prod-deploy-edits",
      "name": "Block direct agent edits or shell writes to production manifests",
      "priority": 250,
      "effect": "deny",
      "actions": ["write_file", "delete_file"],
      "resources": ["deploy/production/**"],
      "reason": "Production manifests require human PR review."
    }
  ]
}
```

---

## Optional: Connecting to an Enterprise Poligin MCP Gateway

Organizations running the commercial **[Poligin Zero-Trust MCP Gateway](https://www.poligin.com)** (for centralized Okta OIN / Microsoft Entra ID group verification, cross-agent `X-Poligin-Passport` mesh governance, and Slack/Teams HITL approvals) can set:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `POLIGIN_GATEWAY_URL` | *(unset — runs locally)* | Enterprise Poligin Gateway URL (`https://...`). When unset, all evaluation runs 100% locally offline. |
| `POLIGIN_FAIL_OPEN` | `true` | When `POLIGIN_GATEWAY_URL` is unreachable, defaults to `allow` unless set to `false` (strict fail-closed). |
| `POLIGIN_SEND_TOOL_ARGS` | `false` | Strips raw file contents and inline shell arguments by default; opt-in `true` redacts secret keys and truncates at `POLIGIN_MAX_ARG_CHARS` (`4096`). |
| `POLIGIN_ALLOW_INSECURE_HTTP` | `false` | Restricts plain `http://` to loopback (`localhost`, `127.0.0.1`, `::1`); remote gateways require `https://`. |
| `POLIGIN_ROLES` / `POLIGIN_GROUPS` | *(unset)* | Optional comma-separated roles/groups for local or gateway policy evaluation. |

---

## Data & Privacy Disclosure

1. **Zero Network Traffic by Default:** When `POLIGIN_GATEWAY_URL` is unset, both the `preToolUse` hook and `stdio` MCP server evaluate policies **100% locally** and make **zero network requests**. Ephemeral session state is stored in an isolated OS temp directory unless `.poligin/` already exists in the workspace, keeping clean Git working trees untouched.
2. **Strict Gateway Data Minimization (`POLIGIN_SEND_TOOL_ARGS=false` Default):** When `POLIGIN_GATEWAY_URL` is configured, file contents, diffs, environment variables, and raw shell command arguments are **never** transmitted—only `user`, `tenant`, `session_id`, `roles`, `groups`, normalized `action`, workspace-relative `resource` (or `shell:<executable>`), and `"arguments": {}`.

---

## Standalone Verification

Run the cross-platform verification suite (requires only `bash` and `python3` — no Docker or external servers):

```bash
./scripts/verify-plugin.sh
```

Verifies:
1. Top-level `permissionDecision` hook output schema (`allow`, `ask`, `deny`).
2. Absolute POSIX (`/repo/deploy/production/app.yaml`) & Windows (`C:\repo\.env`, `C:\repo\.github\workflows\ci.yml`) path normalization against Copilot `cwd`.
3. Chained shell commands (`cd deploy/production && rm -rf app.yaml`), redirection writes (`echo x > .env`), and Base64-encoded command unmasking.
4. Multi-turn Session Taint Tracking (Turn 1 `.env` read taints session &rarr; Turn 2 `curl` upload blocked) + Cumulative Blast-Radius ceiling enforcement.
5. MCP Server workspace discovery via MCP `roots/list` even when spawned with `cwd` set to the plugin directory, plus SHA-384 audit chain verification.
6. Enterprise Gateway privacy minimization, HTTPS enforcement, and `POLIGIN_FAIL_OPEN` behavior.

---

## License & Resources

Licensed under [Apache-2.0](./LICENSE).

- **Poligin Platform & Documentation:** [https://www.poligin.com/docs/index.html](https://www.poligin.com/docs/index.html)
- **Poligin GitHub Organization:** [https://github.com/poligin](https://github.com/poligin)
