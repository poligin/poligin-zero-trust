#!/usr/bin/env python3
"""Poligin Zero-Trust MCP Server (stdio) for GitHub Copilot.

Works 100% standalone offline using the bundled local policy engine, and
automatically bridges to an Enterprise Poligin Gateway when POLIGIN_GATEWAY_URL is set.

Website: https://www.poligin.com
Repository: https://github.com/poligin/poligin-zero-trust
License: Apache-2.0
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from poligin_guard import is_loopback_host, validate_gateway_url  # noqa: E402
from poligin_local_engine import (  # noqa: E402
    PRESET_POLICIES,
    evaluate_local,
    validate_policy_dict,
)

SERVER_INFO = {
    "name": "poligin-zero-trust",
    "version": "1.0.0",
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "poligin_check_access",
        "description": (
            "Evaluate whether an agent tool action on a target resource is ALLOWED, DENIED, "
            "or REQUIRES_APPROVAL under local .poligin/policy.json rules or a connected Enterprise Poligin Gateway."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "description": "Normalized action name (e.g. read_file, write_file, execute_command).",
                },
                "resource": {
                    "type": "string",
                    "description": "Target relative file path or shell:<executable> identifier.",
                },
                "roles": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional caller roles to simulate.",
                },
                "groups": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional Okta / Microsoft Entra ID groups to simulate.",
                },
            },
            "required": ["action", "resource"],
        },
    },
    {
        "name": "poligin_explain_denial",
        "description": (
            "Run a non-mutating Zero-Trust policy trace showing every rule evaluated, "
            "priority order, skip reasons, and exact matching rule."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "Action to trace (e.g. write_file, execute_command)."},
                "resource": {"type": "string", "description": "Target path or resource (e.g. .env, financial/payroll.json)."},
                "roles": {"type": "array", "items": {"type": "string"}},
                "groups": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["action", "resource"],
        },
    },
    {
        "name": "poligin_validate_policy",
        "description": "Validate a Poligin local policy JSON document (.poligin/policy.json) for schema and rule correctness.",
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
        "description": "Generate a starter .poligin/policy.json guardrail template (standard, strict, or finance-readonly).",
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
                    "description": "If true, writes .poligin/policy.json into the current workspace if none exists.",
                },
            },
        },
    },
]


def query_remote_gateway(action: str, resource: str, roles: list[str], groups: list[str]) -> dict[str, Any] | None:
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
    if name in ("poligin_check_access", "poligin_explain_denial"):
        action = str(args.get("action") or "").strip()
        resource = str(args.get("resource") or "").strip()
        if not action or not resource:
            return True, json.dumps({"error": "Both 'action' and 'resource' are required."})
        roles = [str(r) for r in (args.get("roles") or [])]
        groups = [str(g) for g in (args.get("groups") or [])]

        remote = query_remote_gateway(action, resource, roles, groups)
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

        local_res = evaluate_local(action=action, resource=resource, roles=roles, groups=groups)
        if remote and "gateway_unreachable" in remote:
            local_res["gateway_note"] = remote["gateway_unreachable"]
        if name == "poligin_check_access":
            local_res = {k: v for k, v in local_res.items() if k != "trace"}
        return False, json.dumps(local_res, indent=2)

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
            dest = Path.cwd() / ".poligin" / "policy.json"
            if not dest.exists():
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(rendered + "\n", encoding="utf-8")
                wrote_path = str(dest)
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
    for raw_line in sys.stdin:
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

        # JSON-RPC notifications have no id
        if msg_id is None:
            continue

        if method == "initialize":
            params = req.get("params") or {}
            client_proto = params.get("protocolVersion") or "2024-11-05"
            send_message(
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "protocolVersion": client_proto,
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
