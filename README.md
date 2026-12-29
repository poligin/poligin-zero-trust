# Poligin — Zero-Trust Policy Guardrails & MCP Governance for GitHub Copilot

[![Poligin Website](https://img.shields.io/badge/Website-www.poligin.com-0ea5e9?style=flat-square)](https://www.poligin.com)
[![Poligin GitHub](https://img.shields.io/badge/GitHub-poligin%2Fpoligin--zero--trust-181717?style=flat-square&logo=github)](https://github.com/poligin/poligin-zero-trust)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square)](./LICENSE)

**[Poligin](https://www.poligin.com)** ([github.com/poligin](https://github.com/poligin)) brings deterministic **Zero-Trust `preToolUse` guardrails**, **local `.poligin/policy.json` RBAC/ABAC policy authoring**, and **MCP access explainability** to GitHub Copilot (Copilot CLI, VS Code, and GitHub Coding Agent).

Every component in this plugin works **100% standalone and offline out of the box** (using only Python 3 standard library—no Docker, external servers, or API keys required), and optionally connects to an enterprise **[Poligin Zero-Trust MCP Gateway](https://www.poligin.com)** when `POLIGIN_GATEWAY_URL` is configured.

---

## Included Components (Agent Plugins 1.0)

| Path | Component | Standalone Offline? | Purpose |
| :--- | :--- | :---: | :--- |
| `plugin.json` | **Plugin Manifest** | Yes | Agent Plugins v1.0.0 manifest (`copilot plugin install`) |
| `mcp.json` + `scripts/poligin_mcp_server.py` | **Local `stdio` MCP Server** | Yes | Exposes `poligin_check_access`, `poligin_explain_denial`, `poligin_validate_policy`, and `poligin_init_policy` locally out of the box (and bridges to `POLIGIN_GATEWAY_URL` if set) |
| `com.github.copilot/hooks/hooks.json` + `scripts/poligin-guard.{sh,ps1}` | **`preToolUse` Hook** | Yes | Evaluates `.poligin/policy.json` + baseline Zero-Trust rules locally with **zero network calls**: allows normal edits/reads and prompts confirmation (`ask`) before modifying `.env`, keys, CI workflows, or running destructive commands |
| `skills/poligin-governance/SKILL.md` | **Agent Skill** | Yes | Guides Copilot in authoring `.poligin/policy.json` guardrails, debugging rule priority traces, and configuring Okta / Microsoft Entra ID policies |
| `com.github.copilot/agents/poligin-policy-architect.agent.md` | **Custom Agent** | Yes | Least-privilege AI Security & Policy Architect persona |

---

## Installation & Quickstart

Requirements: `python3` (3.9+, standard library only — zero `pip` packages required).

```bash
# Install directly from GitHub
copilot plugin install https://github.com/poligin/poligin-zero-trust

# Or once listed in the Awesome Copilot marketplace
copilot plugin install poligin-zero-trust@awesome-copilot
```

### Out-of-the-Box Local Behavior (Zero Setup)
Immediately after installation, **without** running any external server:
- **Normal coding tasks (`allow`):** Reading files, editing `src/**` or `tests/**`, and running dev tools (`git`, `npm`, `pytest`, `go`) proceed without interruption.
- **High-impact mutations (`ask`):** Writing to `.env*`, `*.pem`, `*id_rsa*`, or `.github/workflows/*`, or invoking cloud/destructive CLIs (`rm`, `terraform`, `kubectl`, `aws`, `az`, `gcloud`) prompts for confirmation instead of executing blindly.
- **Built-in MCP Tools:** Ask Copilot to run `poligin_init_policy` (to scaffold `.poligin/policy.json`), `poligin_validate_policy`, or `poligin_explain_denial` to trace why any action is allowed, prompted, or denied.

---

## Customizing Local Workspace Policies (`.poligin/policy.json`)

Drop a `.poligin/policy.json` file in your repository root (or generate one via the `poligin_init_policy` MCP tool):

```json
{
  "version": "1.0",
  "strategy": "first_match",
  "default_effect": "allow",
  "include_baseline": true,
  "rules": [
    {
      "id": "deny-prod-deploy-edits",
      "name": "Block direct agent edits to production manifests",
      "priority": 250,
      "effect": "deny",
      "roles": ["*"],
      "groups": ["*"],
      "actions": ["write_file", "delete_file"],
      "resources": ["deploy/production/*", "infra/prod/*"],
      "reason": "Production manifests require human PR review."
    }
  ]
}
```

---

## Optional: Connecting to an Enterprise Poligin MCP Gateway

Organizations running the commercial **[Poligin Zero-Trust MCP Gateway](https://www.poligin.com)** (with centralized Okta OIDC / OIN, Microsoft Entra ID group verification, toxic-flow taint tracking, and Slack/Teams HITL approvals) can point the plugin at their gateway via environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `POLIGIN_GATEWAY_URL` | *(unset — runs locally)* | Enterprise Poligin Gateway URL (e.g. `https://poligin.internal.example.com`). When unset, all evaluation runs 100% locally offline. |
| `POLIGIN_POLICY_FILE` | `.poligin/policy.json` | Optional custom path to a local JSON policy file. |
| `POLIGIN_MODE` | `active` | Set to `off` to bypass all hook checks temporarily. |
| `POLIGIN_FAIL_OPEN` | `true` | When `POLIGIN_GATEWAY_URL` is set and unreachable, defaults to `allow` unless explicitly set to `false` (strict fail-closed). |
| `POLIGIN_AUTH_TOKEN` | *(unset)* | Optional Okta OIDC or Microsoft Entra ID Bearer JWT sent in-memory via `Authorization` header. |
| `POLIGIN_TENANT` / `POLIGIN_USER` | `acme` / `copilot-user` | Target Poligin tenant (`X-Tenant-Id`) and fallback caller ID. |
| `POLIGIN_ROLES` / `POLIGIN_GROUPS` | *(unset)* | Comma-separated roles/groups for local or gateway simulation. |
| `POLIGIN_SEND_TOOL_ARGS` | `false` | Controls whether sanitized tool arguments are sent when `POLIGIN_GATEWAY_URL` is set (see **Data & Privacy Disclosure**). |
| `POLIGIN_MAX_ARG_CHARS` | `4096` | Max string length when `POLIGIN_SEND_TOOL_ARGS=true`. |
| `POLIGIN_ALLOW_INSECURE_HTTP` | `false` | Plain `http://` is restricted to loopback (`localhost`, `127.0.0.1`, `::1`); remote gateways must use `https://`. |

---

## Data & Privacy Disclosure

1. **Zero Network Traffic by Default:** When `POLIGIN_GATEWAY_URL` is unset (the default), both the `preToolUse` hook and the `stdio` MCP server evaluate policies **100% locally on your machine** and make **zero network requests**.
2. **Customer-Controlled Gateway Only:** When `POLIGIN_GATEWAY_URL` is configured, requests are sent exclusively to `${POLIGIN_GATEWAY_URL}/api/v1/prompts/evaluate`—never to any hardcoded cloud endpoint.
3. **Strict Data Minimization (`POLIGIN_SEND_TOOL_ARGS=false` Default):**
   - **Never transmitted by default:** File contents (`content`, `file_text`, `new_str`, `old_str`, `patch`, `diff`), environment variables, and shell command flags or inline arguments.
   - **Metadata transmitted (only when `POLIGIN_GATEWAY_URL` is set):** `user`, `tenant`, `agent`, `roles`, `groups`, normalized `action` (`read_file`, `write_file`, `execute_command`, or MCP tool name), sanitized `resource` (relative file path or base executable name such as `shell:git` — **without** command arguments), synthetic `prompt` summary, and `"arguments": {}`.
4. **Opt-In Deep Inspection (`POLIGIN_SEND_TOOL_ARGS=true`):**
   - Only if an administrator explicitly sets `POLIGIN_SEND_TOOL_ARGS=true`, tool arguments are included after redacting secret-like keys (`password`, `secret`, `token`, `api_key`, `authorization`, `credential`, `private_key`, `cookie`) to `"[REDACTED]"` and truncating strings at `POLIGIN_MAX_ARG_CHARS` (`4096`).

---

## Standalone Verification

Clone the repository and run the self-contained verification suite (requires only `bash` and `python3` — no Docker or external services):

```bash
./scripts/verify-plugin.sh
```

This verifies:
1. Local baseline & `.poligin/policy.json` hook decisions (`allow` for workspace code, `ask` for `.env`/workflow edits, `deny` for custom blocked paths).
2. Gateway data minimization (>200 KB file contents and inline shell secrets stripped; remote `http://` blocked; `POLIGIN_FAIL_OPEN` honored).
3. Live JSON-RPC 2.0 `stdio` MCP server (`initialize`, `tools/list`, `poligin_check_access`, `poligin_explain_denial`, `poligin_validate_policy`, and `poligin_init_policy`).

---

## License & Resources

Licensed under [Apache-2.0](./LICENSE).

- **Poligin Platform & Enterprise Documentation:** [https://www.poligin.com](https://www.poligin.com)
- **Poligin GitHub Organization:** [https://github.com/poligin](https://github.com/poligin)
