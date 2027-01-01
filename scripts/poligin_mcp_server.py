#!/usr/bin/env python3
"""Poligin Zero-Trust MCP Server (stdio) for GitHub Copilot.

Works 100% standalone offline using the bundled stateful policy engine, and
automatically bridges to an Enterprise Poligin Gateway when POLIGIN_GATEWAY_URL is set.

Workspace Resolution Order (solves plugin-cache cwd isolation):
1. Explicit `workspace_dir` tool argument when passed by the agent.
2. `POLIGIN_WORKSPACE_DIR` / `POLIGIN_POLICY_FILE` environment variables.
3. MCP `roots/list` client capability negotiation (`file://` POSIX & Windows roots).
4. Process `cwd` (with an explicit safety guard refusing to pollute `PLUGIN_ROOT`).

Website: https://www.poligin.com
Repository: https://github.com/poligin/poligin-zero-trust
License: Apache-2.0
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
PLUGIN_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from poligin_guard import is_loopback_host, validate_gateway_url  # noqa: E402
from poligin_local_engine import (  # noqa: E402
    PRESET_POLICIES,
    evaluate_local,
    load_session_state,
    normalize_resource_path,
    reset_session_state,
    resolve_workspace_root,
    validate_policy_dict,
    verify_audit_chain,
)

SERVER_INFO = {
    "name": "poligin-zero-trust",
    "version": "1.1.0",
}

WORKSPACE_DIR_PROP = {
    "type": "string",
    "description": "Optional repository workspace root path (auto-detected from MCP roots or cwd when omitted).",
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "poligin_check_access",
        "description": (
            "Evaluate whether an agent tool action or shell command chain is ALLOWED, DENIED, "
            "or REQUIRES_APPROVAL under workspace .poligin/policy.json, session taints, and blast-radius budgets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "description": "Action name (read_file, write_file, delete_file, execute_command, web_fetch).",
                },
                "resource": {
                    "type": "string",
                    "description": "Target file path (absolute or relative) or shell:<executable> / command string.",
                },
                "command": {
                    "type": "string",
                    "description": "Optional full shell command string (e.g. 'cd deploy && rm -rf prod') when action=execute_command.",
                },
                "roles": {"type": "array", "items": {"type": "string"}, "description": "Optional caller roles."},
                "groups": {"type": "array", "items": {"type": "string"}, "description": "Optional Okta / Entra ID groups."},
                "workspace_dir": WORKSPACE_DIR_PROP,
            },
            "required": ["action", "resource"],
        },
    },
    {
        "name": "poligin_explain_denial",
        "description": (
            "Run a non-mutating Zero-Trust policy trace showing normalized paths, unpacked shell chains, "
            "active session taints, blast-radius score, skipped rules, and the winning rule."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "Action to trace (read_file, write_file, execute_command)."},
                "resource": {"type": "string", "description": "Target file path or shell:<executable>."},
                "command": {"type": "string", "description": "Optional full shell command string for chain analysis."},
                "roles": {"type": "array", "items": {"type": "string"}},
                "groups": {"type": "array", "items": {"type": "string"}},
                "workspace_dir": WORKSPACE_DIR_PROP,
            },
            "required": ["action", "resource"],
        },
    },
    {
        "name": "poligin_session_status",
        "description": (
            "Inspect active multi-turn session taints (SECRET, PII, FINANCIAL, UNTRUSTED_INPUT), "
            "taint source files, cumulative blast-radius budget, and SHA-384 audit ledger integrity."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Optional session identifier (default: 'default')."},
                "workspace_dir": WORKSPACE_DIR_PROP,
            },
        },
    },
    {
        "name": "poligin_reset_session",
        "description": "Clear active session taints and reset the cumulative session blast-radius counter after human review.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Optional session identifier (default: 'default')."},
                "workspace_dir": WORKSPACE_DIR_PROP,
            },
        },
    },
    {
        "name": "poligin_validate_policy",
        "description": "Validate a Poligin local policy JSON document (.poligin/policy.json), including strategies and AST conditions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy_json": {
                    "type": "string",
                    "description": "JSON string of a .poligin/policy.json document to validate.",
                }
            },
            "required": ["policy_json"],
        },
    },
    {
        "name": "poligin_init_policy",
        "description": "Generate a starter .poligin/policy.json guardrail template (standard, strict, or finance-readonly) in the user's workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "preset": {
                    "type": "string",
                    "enum": ["standard", "strict", "finance-readonly"],
                    "description": "Starter guardrail preset name.",
                },
                "write_to_workspace": {
                    "type": "boolean",
                    "description": "If true, writes .poligin/policy.json into the target workspace if none exists.",
                },
                "workspace_dir": WORKSPACE_DIR_PROP,
            },
        },
    },
]


class MCPWorkspaceSession:
    """Tracks MCP client capabilities and negotiated workspace roots (`roots/list`)."""

    def __init__(self) -> None:
        self.client_supports_roots = False
        self.discovered_roots: list[Path] = []
        self._roots_queried = False
        self._next_req_id = 1

    def on_initialize(self, params: dict[str, Any]) -> None:
        caps = params.get("capabilities")
        if isinstance(caps, dict) and "roots" in caps:
            self.client_supports_roots = True

    def on_roots_changed(self) -> None:
        self._roots_queried = False

    @staticmethod
    def _file_uri_to_path(uri: str) -> Path | None:
        raw = uri.strip()
        if not raw:
            return None
        if raw.startswith("file://"):
            parsed = urllib.parse.urlsplit(raw)
            p_str = urllib.parse.unquote(parsed.path or "")
            if re.match(r"^/[A-Za-z]:/", p_str):
                p_str = p_str[1:]
            return Path(p_str) if p_str else None
        return Path(raw)

    def query_client_roots_if_supported(self) -> None:
        if self._roots_queried or not self.client_supports_roots:
            return
        self._roots_queried = True
        req_id = f"poligin-roots-{self._next_req_id}"
        self._next_req_id += 1
        send_message({"jsonrpc": "2.0", "id": req_id, "method": "roots/list", "params": {}})

        while True:
            raw_line = sys.stdin.readline()
            if not raw_line:
                break
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
            if msg.get("id") == req_id:
                res = msg.get("result")
                if isinstance(res, dict) and isinstance(res.get("roots"), list):
                    roots: list[Path] = []
                    for entry in res["roots"]:
                        if isinstance(entry, dict) and isinstance(entry.get("uri"), str):
                            p = self._file_uri_to_path(entry["uri"])
                            if p is not None:
                                roots.append(p)
                    self.discovered_roots = roots
                break

    def effective_workspace(self, explicit_workspace_dir: str | None) -> tuple[Path | None, str | None]:
        """Resolve target workspace root while preventing writes into PLUGIN_ROOT cache."""
        if explicit_workspace_dir and explicit_workspace_dir.strip():
            return resolve_workspace_root(explicit_workspace_dir.strip()), None

        env_ws = os.environ.get("POLIGIN_WORKSPACE_DIR", "").strip()
        if env_ws:
            candidate = Path(env_ws).expanduser()
            try:
                return candidate.resolve(), None
            except OSError:
                return candidate, None

        env_pol = os.environ.get("POLIGIN_POLICY_FILE", "").strip()
        if env_pol:
            return resolve_workspace_root(None), None

        # Prefer authoritative MCP client roots (`roots/list`) before falling back to process cwd
        self.query_client_roots_if_supported()
        if self.discovered_roots:
            first = self.discovered_roots[0]
            try:
                return first.resolve(), None
            except OSError:
                return first, None

        cwd = Path.cwd()
        try:
            resolved_cwd = cwd.resolve()
        except OSError:
            resolved_cwd = cwd

        if resolved_cwd == PLUGIN_ROOT.resolve():
            return (
                None,
                "MCP server process cwd is the installed plugin directory and the client did not provide MCP roots; "
                "pass 'workspace_dir' pointing to the user's repository root.",
            )
        return resolved_cwd, None


MCP_STATE = MCPWorkspaceSession()


def query_remote_gateway(
    action: str,
    resource: str,
    roles: list[str],
    groups: list[str],
) -> dict[str, Any] | None:
    raw_gw = os.environ.get("POLIGIN_GATEWAY_URL", "").strip()
    if not raw_gw:
        return None
    allow_insecure = os.environ.get("POLIGIN_ALLOW_INSECURE_HTTP", "").strip().lower() in ("1", "true", "yes")
    gw_url, err = validate_gateway_url(raw_gw, allow_insecure)
    if err or not gw_url:
        return {"error": f"Invalid POLIGIN_GATEWAY_URL: {err}"}

    tenant = os.environ.get("POLIGIN_TENANT", "acme").strip() or "acme"
    user_id = os.environ.get("POLIGIN_USER", "copilot-user").strip() or "copilot-user"
    token = os.environ.get("POLIGIN_AUTH_TOKEN", "").strip()

    body = json.dumps(
        {
            "user": user_id,
            "tenant": tenant,
            "agent": "github-copilot-mcp",
            "roles": roles,
            "groups": groups,
            "action": action,
            "resource": resource,
            "prompt": f"MCP governance check: {action} on {resource}",
            "arguments": {},
        }
    ).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Tenant-Id": tenant,
        "X-Agent-Id": "github-copilot-mcp",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    parsed = urllib.parse.urlsplit(gw_url)
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if parsed.hostname and is_loopback_host(parsed.hostname)
        else urllib.request.build_opener()
    )
    req = urllib.request.Request(f"{gw_url}/api/v1/prompts/evaluate", data=body, headers=headers, method="POST")
    try:
        with opener.open(req, timeout=6.0) as resp:
            data = json.loads(resp.read(262144).decode("utf-8", errors="replace"))
        if isinstance(data, dict):
            data["mode"] = "enterprise_gateway"
            data["gateway_url"] = gw_url
            return data
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return {"gateway_unreachable": str(exc), "fallback": "local_policy"}
    return None


def handle_tool_call(name: str, args: dict[str, Any]) -> tuple[bool, str]:
    ws_arg = str(args.get("workspace_dir") or "").strip() or None

    if name in ("poligin_check_access", "poligin_explain_denial"):
        action = str(args.get("action") or "").strip()
        resource = str(args.get("resource") or "").strip()
        command_str = str(args.get("command") or "").strip() or None
        if not action or not resource:
            return True, json.dumps({"error": "Both 'action' and 'resource' are required."})
        if action == "execute_command" and not command_str and not resource.startswith("shell:"):
            command_str = resource

        roles = [str(r) for r in (args.get("roles") or [])]
        groups = [str(g) for g in (args.get("groups") or [])]
        ws_dir, _ = MCP_STATE.effective_workspace(ws_arg)
        norm_res = (
            normalize_resource_path(resource, workspace_dir=ws_dir, fallback=resource)[0]
            if ws_dir and action != "execute_command"
            else resource
        )

        remote = query_remote_gateway(action, norm_res, roles, groups)
        if remote and "allowed" in remote:
            if name == "poligin_check_access":
                summary = {
                    "mode": "enterprise_gateway",
                    "allowed": remote.get("allowed"),
                    "effect": remote.get("effect"),
                    "rule_id": remote.get("rule_id"),
                    "reason": remote.get("reason"),
                }
                return False, json.dumps(summary, indent=2)
            return False, json.dumps(remote, indent=2)

        local_res = evaluate_local(
            action=action,
            resource=resource,
            roles=roles,
            groups=groups,
            workspace_dir=ws_dir,
            command_str=command_str,
            mutate_session=False,  # Diagnostic MCP checks never mutate live session state
        )
        if remote and "gateway_unreachable" in remote:
            local_res["gateway_note"] = remote["gateway_unreachable"]
        if name == "poligin_check_access":
            local_res = {k: v for k, v in local_res.items() if k != "trace"}
        return False, json.dumps(local_res, indent=2)

    if name == "poligin_session_status":
        ws_dir, ws_err = MCP_STATE.effective_workspace(ws_arg)
        target_ws = ws_dir or Path.cwd()
        sid = str(args.get("session_id") or "default").strip() or "default"
        state = load_session_state(target_ws, session_id=sid)
        audit = verify_audit_chain(target_ws)
        out: dict[str, Any] = {
            "workspace": str(target_ws),
            "session_id": state["session_id"],
            "active_taints": state["taints"],
            "taint_sources": state["taint_sources"],
            "blast_radius": state["blast_radius"],
            "turn_count": state["turn_count"],
            "audit_chain": audit,
        }
        if ws_err:
            out["workspace_note"] = ws_err
        return False, json.dumps(out, indent=2)

    if name == "poligin_reset_session":
        ws_dir, ws_err = MCP_STATE.effective_workspace(ws_arg)
        if ws_err and ws_dir is None:
            return True, json.dumps({"error": ws_err}, indent=2)
        sid = str(args.get("session_id") or "default").strip() or "default"
        cleared = reset_session_state(ws_dir, session_id=sid)
        return False, json.dumps({"status": "reset", "session": cleared}, indent=2)

    if name == "poligin_validate_policy":
        raw_json = str(args.get("policy_json") or "")
        try:
            parsed = json.loads(raw_json)
        except ValueError as exc:
            return False, json.dumps({"valid": False, "errors": [f"Invalid JSON: {exc}"]}, indent=2)
        errs = validate_policy_dict(parsed)
        return False, json.dumps({"valid": len(errs) == 0, "errors": errs}, indent=2)

    if name == "poligin_init_policy":
        preset = str(args.get("preset") or "standard").strip().lower()
        template = PRESET_POLICIES.get(preset, PRESET_POLICIES["standard"])
        rendered = json.dumps(template, indent=2)
        wrote_path = None
        if bool(args.get("write_to_workspace", False)):
            ws_dir, ws_err = MCP_STATE.effective_workspace(ws_arg)
            if ws_err or ws_dir is None:
                return True, json.dumps({"error": ws_err or "Unable to resolve workspace_dir", "policy": template}, indent=2)
            dest = ws_dir / ".poligin" / "policy.json"
            if not dest.exists():
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(rendered + "\n", encoding="utf-8")
                wrote_path = str(dest)
            else:
                wrote_path = f"{dest} (already exists; not overwritten)"
        out = {
            "preset": preset,
            "written_to": wrote_path,
            "policy": template,
        }
        return False, json.dumps(out, indent=2)

    return True, json.dumps({"error": f"Unknown tool: {name}"})


def send_message(msg: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def main() -> int:
    while True:
        raw_line = sys.stdin.readline()
        if not raw_line:
            break
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            continue
        if not isinstance(req, dict):
            continue

        method = req.get("method", "")
        msg_id = req.get("id")

        if msg_id is None:
            if method == "notifications/roots/list_changed":
                MCP_STATE.on_roots_changed()
            continue

        if method == "initialize":
            params = req.get("params") or {}
            if isinstance(params, dict):
                MCP_STATE.on_initialize(params)
            client_proto = params.get("protocolVersion") if isinstance(params, dict) else None
            send_message(
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "protocolVersion": client_proto or "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": SERVER_INFO,
                    },
                }
            )
        elif method == "ping":
            send_message({"jsonrpc": "2.0", "id": msg_id, "result": {}})
        elif method == "tools/list":
            send_message({"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            params = req.get("params") or {}
            t_name = str(params.get("name") or "")
            t_args = params.get("arguments") or {}
            if not isinstance(t_args, dict):
                t_args = {}
            is_err, text_out = handle_tool_call(t_name, t_args)
            send_message(
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": text_out}],
                        "isError": is_err,
                    },
                }
            )
        else:
            send_message(
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
