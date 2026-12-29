# Poligin Zero-Trust `preToolUse` Hook

GitHub Copilot `preToolUse` governance hook powered by **[Poligin](https://www.poligin.com)** ([https://github.com/poligin/poligin-zero-trust](https://github.com/poligin/poligin-zero-trust)).

## Dual-Mode Execution

1. **Standalone Local Mode (Default — `POLIGIN_GATEWAY_URL` unset):**
   - Evaluates `.poligin/policy.json` (if present in the workspace) plus built-in Zero-Trust baseline rules **100% locally with zero network calls**.
   - Normal reads, `src/` edits, and developer CLIs (`git`, `npm`, `pytest`, `go`) return `allow`.
   - Edits to `.env*`, private keys (`*.pem`, `*id_rsa*`), `.github/workflows/*`, or destructive CLIs (`rm`, `terraform`, `kubectl`) return `ask` so the developer confirms before execution.
2. **Enterprise Gateway Mode (Opt-In — `POLIGIN_GATEWAY_URL` set):**
   - Evaluates centralized Okta OIDC / Microsoft Entra ID policies against `${POLIGIN_GATEWAY_URL}/api/v1/prompts/evaluate`.
   - Defaults to `POLIGIN_FAIL_OPEN=true` unless `POLIGIN_FAIL_OPEN=false` is explicitly configured.
   - Enforces `https://` for all non-loopback gateway hosts.

## Path Resolution

- **Installed via Copilot Plugin (`copilot plugin install`):** `com.github.copilot/hooks/hooks.json` invokes `"${PLUGIN_ROOT}/scripts/poligin-guard.sh"` (and `.ps1` on Windows), resolving directly to the installed plugin root.
- **Manual Repository Hook (`.github/hooks/`):** If copied manually into `.github/hooks/poligin-zero-trust/`, set `"cwd": "."` and `"bash": "bash .github/hooks/poligin-zero-trust/scripts/poligin-guard.sh"`.

## Data & Privacy Disclosure

- **When `POLIGIN_GATEWAY_URL` is unset:** Zero network requests are made; no tool data leaves your machine.
- **When `POLIGIN_GATEWAY_URL` is set (`POLIGIN_SEND_TOOL_ARGS=false` default):** Raw file contents, patches, diffs, and shell command arguments are **never** transmitted—only `user`, `tenant`, `roles`, `groups`, normalized `action`, relative `resource` path (or base shell executable `shell:<name>`), and `"arguments": {}`.
