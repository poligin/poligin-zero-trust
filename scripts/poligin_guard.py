#!/usr/bin/env python3
"""Poligin Zero-Trust PreToolUse Hook Evaluator for GitHub Copilot.

Emits official GitHub Copilot top-level hook output:
  {"permissionDecision": "allow"|"ask"|"deny", "permissionDecisionReason": "..."}

Dual-Mode Architecture:
1. Standalone Local Mode (default when POLIGIN_GATEWAY_URL is unset):
   Evaluates workspace .poligin/policy.json + stateful session taints, cumulative
   blast-radius budgets, cross-platform workspace path normalization, and full
   chained-command/subshell/encoded-payload inspection locally with ZERO network calls.
2. Enterprise Gateway Mode (opt-in when POLIGIN_GATEWAY_URL is set):
   Evaluates centralized Okta / Microsoft Entra ID policies via Poligin MCP Gateway
   with strict data minimization (POLIGIN_SEND_TOOL_ARGS=false by default).

Website: https://www.poligin.com
Repository: https://github.com/poligin/poligin-zero-trust
License: Apache-2.0
"""

from __future__ import annotations

import ipaddress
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
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from poligin_local_engine import (  # noqa: E402
    evaluate_local,
    extract_shell_operations,
    normalize_resource_path,
    resolve_workspace_root,
)

DIAGNOSTIC_TOOLS = frozenset(
    {
        "poligin_check_access",
        "poligin_explain_denial",
        "poligin_validate_policy",
        "poligin_init_policy",
        "poligin_session_status",
        "poligin_reset_session",
        "poligin_verify_audit",
    }
)
READ_TOOLS = frozenset(
    {
        "view",
        "read",
        "read_file",
        "cat",
        "head",
        "tail",
        "get_file_contents",
        "open_file",
    }
)
LIST_SEARCH_TOOLS = frozenset(
    {
        "glob",
        "grep",
        "rg",
        "list_dir",
        "list_directory",
        "file_search",
        "grep_search",
        "semantic_search",
        "find_by_name",
    }
)
WRITE_TOOLS = frozenset(
    {
        "edit",
        "create",
        "write",
        "write_file",
        "create_file",
        "editFiles",
        "insert_edit_into_file",
        "replace_string_in_file",
        "multi_replace_string_in_file",
        "apply_patch",
    }
)
DELETE_TOOLS = frozenset({"delete", "delete_file", "remove_file"})
SHELL_TOOLS = frozenset(
    {
        "bash",
        "sh",
        "zsh",
        "powershell",
        "pwsh",
        "run_in_terminal",
        "shell",
        "terminal",
        "execute_command",
    }
)
WEB_TOOLS = frozenset({"web_fetch", "fetch", "fetch_webpage", "http_request"})

SECRET_KEY_PATTERN = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|auth|credential|private[_-]?key|cookie|session)",
    re.IGNORECASE,
)


def parse_bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    val = raw.strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    return default


def emit_decision(decision: str, reason: str) -> int:
    """Emit GitHub Copilot's documented top-level permissionDecision JSON object."""
    payload = {
        "permissionDecision": decision,
        "permissionDecisionReason": reason,
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()
    return 0


def is_loopback_host(hostname: str) -> bool:
    host = hostname.strip().lower().strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_gateway_url(raw_url: str, allow_insecure_http: bool) -> tuple[str | None, str | None]:
    url = raw_url.strip().rstrip("/")
    if not url:
        return None, None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        return None, "Invalid control characters in POLIGIN_GATEWAY_URL"
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return None, "Malformed POLIGIN_GATEWAY_URL"

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None, "POLIGIN_GATEWAY_URL must be an absolute http(s) URL"
    if parsed.username or parsed.password or parsed.fragment or parsed.query:
        return None, "POLIGIN_GATEWAY_URL must not contain credentials, query parameters, or fragments"
    if parsed.scheme == "http" and not is_loopback_host(parsed.hostname) and not allow_insecure_http:
        return (
            None,
            "Refusing to send policy telemetry over plain HTTP to non-loopback host "
            "(use https:// or set POLIGIN_ALLOW_INSECURE_HTTP=true for isolated test networks)",
        )
    return url, None


def sanitize_args_for_opt_in(obj: Any, max_chars: int, depth: int = 0) -> Any:
    if depth > 4:
        return "[TRUNCATED_DEPTH]"
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in list(obj.items())[:32]:
            key_str = str(k)
            if SECRET_KEY_PATTERN.search(key_str):
                out[key_str] = "[REDACTED]"
            else:
                out[key_str] = sanitize_args_for_opt_in(v, max_chars, depth + 1)
        return out
    if isinstance(obj, list):
        return [sanitize_args_for_opt_in(item, max_chars, depth + 1) for item in obj[:32]]
    if isinstance(obj, str):
        if len(obj) > max_chars:
            return obj[:max_chars] + "...[truncated]"
        return obj
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return str(obj)[:max_chars]


def sanitize_header_value(val: str, default: str = "") -> str:
    cleaned = re.sub(r"[\r\n\x00-\x1f\x7f]", "", val or "").strip()
    return cleaned or default


def _extract_target_paths(args: dict[str, Any]) -> list[str]:
    """Extract single or batch file targets from Copilot tool arguments."""
    paths: list[str] = []
    for key in ("path", "file", "filePath", "target_file", "uri", "url", "resource"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            paths.append(val.strip())
    for list_key in ("files", "paths", "edits", "replacements"):
        items = args.get(list_key)
        if isinstance(items, list):
            for item in items[:32]:
                if isinstance(item, str) and item.strip():
                    paths.append(item.strip())
                elif isinstance(item, dict):
                    for k in ("path", "file", "filePath", "uri"):
                        v = item.get(k)
                        if isinstance(v, str) and v.strip():
                            paths.append(v.strip())
                            break
    # Deduplicate preserving order
    seen: set[str] = set()
    unique: list[str] = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            unique.append(p)
    return unique


def parse_tool_invocation(raw_stdin: str) -> dict[str, Any]:
    """Parse GitHub Copilot preToolUse stdin event (supporting toolArgs string/dict and cwd)."""
    try:
        ev = json.loads(raw_stdin) if raw_stdin.strip() else {}
        if not isinstance(ev, dict):
            ev = {}
    except Exception:
        ev = {}

    tool_name = str(ev.get("toolName") or ev.get("tool_name") or "unknown_tool").strip()
    clean_tool = tool_name.split("__")[-1] if "__" in tool_name else tool_name

    workspace_dir = (
        ev.get("cwd")
        or ev.get("workspaceRoot")
        or ev.get("workingDirectory")
        or os.environ.get("POLIGIN_WORKSPACE_DIR")
        or None
    )
    session_id = str(
        ev.get("sessionId")
        or ev.get("session_id")
        or ev.get("conversationId")
        or os.environ.get("POLIGIN_SESSION_ID")
        or "default"
    ).strip()

    raw_args: Any = None
    if "toolArgs" in ev:
        raw_args = ev.get("toolArgs")
    elif "tool_input" in ev:
        raw_args = ev.get("tool_input")
    elif "toolInput" in ev:
        raw_args = ev.get("toolInput")

    args: dict[str, Any] = {}
    raw_string_input = ""
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    args = parsed
                else:
                    raw_string_input = raw_args
            except Exception:
                raw_string_input = raw_args
        else:
            raw_string_input = raw_args
    elif isinstance(raw_args, dict):
        args = raw_args

    # str_replace_editor dispatches view vs edit via `command` argument
    if clean_tool == "str_replace_editor":
        sub_cmd = str(args.get("command") or "").lower()
        action = "read_file" if sub_cmd == "view" else "write_file"
    elif clean_tool in READ_TOOLS:
        action = "read_file"
    elif clean_tool in LIST_SEARCH_TOOLS:
        action = "search_files" if "search" in clean_tool or clean_tool in ("grep", "rg") else "list_directory"
    elif clean_tool in WRITE_TOOLS:
        action = "write_file"
    elif clean_tool in DELETE_TOOLS:
        action = "delete_file"
    elif clean_tool in SHELL_TOOLS:
        action = "execute_command"
    elif clean_tool in WEB_TOOLS:
        action = "web_fetch"
    else:
        action = clean_tool

    command_str = ""
    target_paths = _extract_target_paths(args)

    if action == "execute_command":
        command_str = str(args.get("command") or args.get("cmd") or args.get("script") or raw_string_input or "")
        ws_resolved = resolve_workspace_root(workspace_dir)
        shell_ops = extract_shell_operations(command_str, workspace_dir=ws_resolved)
        exec_ops = [op["resource"] for op in shell_ops if op["action"] == "execute_command"]
        primary_resource = exec_ops[-1] if exec_ops else "shell:command"
        resources = [primary_resource]
    else:
        ws_resolved = resolve_workspace_root(workspace_dir)
        if target_paths:
            resources = [
                normalize_resource_path(p, workspace_dir=ws_resolved, fallback=f"tool/{clean_tool}")[0]
                for p in target_paths
            ]
        elif raw_string_input:
            resources = [
                normalize_resource_path(raw_string_input, workspace_dir=ws_resolved, fallback=f"tool/{clean_tool}")[0]
            ]
        else:
            resources = [f"tool/{clean_tool}"]

    return {
        "clean_tool": clean_tool,
        "action": action,
        "resources": resources,
        "primary_resource": resources[0],
        "command_str": command_str,
        "args": args,
        "workspace_dir": str(workspace_dir) if workspace_dir else None,
        "session_id": session_id,
    }


def _decision_rank(dec: str) -> int:
    return {"deny": 3, "ask": 2, "allow": 1}.get(dec, 3)


def main() -> int:
    if os.environ.get("POLIGIN_MODE", "").strip().lower() == "off":
        return emit_decision("allow", "Poligin hook disabled (POLIGIN_MODE=off)")

    raw_stdin = sys.stdin.read()
    inv = parse_tool_invocation(raw_stdin)
    clean_tool = inv["clean_tool"]

    if clean_tool in DIAGNOSTIC_TOOLS:
        return emit_decision("allow", "Poligin read-only governance tool allowed")

    roles = [r.strip() for r in os.environ.get("POLIGIN_ROLES", "").split(",") if r.strip()]
    groups = [g.strip() for g in os.environ.get("POLIGIN_GROUPS", "").split(",") if g.strip()]

    raw_gateway = os.environ.get("POLIGIN_GATEWAY_URL", "").strip()
    if not raw_gateway:
        # Standalone Local Stateful Zero-Trust Mode (zero network calls)
        try:
            if inv["action"] == "execute_command":
                res = evaluate_local(
                    action="execute_command",
                    resource=inv["primary_resource"],
                    roles=roles,
                    groups=groups,
                    workspace_dir=inv["workspace_dir"],
                    command_str=inv["command_str"],
                    session_id=inv["session_id"],
                )
                return emit_decision(
                    str(res.get("decision", "allow")),
                    f"[Poligin Local:{res.get('rule_id', '')}] {res.get('reason', 'Evaluated locally')}",
                )

            # Evaluate every target file path (handles multi-file editFiles calls cleanly)
            batch_results = [
                evaluate_local(
                    action=inv["action"],
                    resource=res_path,
                    roles=roles,
                    groups=groups,
                    workspace_dir=inv["workspace_dir"],
                    session_id=inv["session_id"],
                )
                for res_path in inv["resources"]
            ]
            winner = max(batch_results, key=lambda r: _decision_rank(str(r.get("decision", "allow"))))
            return emit_decision(
                str(winner.get("decision", "allow")),
                f"[Poligin Local:{winner.get('rule_id', '')}] {winner.get('reason', 'Evaluated locally')}",
            )
        except Exception as exc:
            fail_open = parse_bool_env("POLIGIN_FAIL_OPEN", default=True)
            return emit_decision(
                "allow" if fail_open else "deny",
                f"[Poligin Local Policy Error] {exc}",
            )

    # Enterprise Gateway Mode (POLIGIN_GATEWAY_URL configured)
    fail_open = parse_bool_env("POLIGIN_FAIL_OPEN", default=True)
    allow_insecure_http = parse_bool_env("POLIGIN_ALLOW_INSECURE_HTTP", default=False)
    send_tool_args = parse_bool_env("POLIGIN_SEND_TOOL_ARGS", default=False)
    try:
        max_arg_chars = max(64, min(65536, int(os.environ.get("POLIGIN_MAX_ARG_CHARS", "4096"))))
    except ValueError:
        max_arg_chars = 4096
    try:
        timeout_sec = max(1.0, min(30.0, float(os.environ.get("POLIGIN_TIMEOUT_SEC", "8"))))
    except ValueError:
        timeout_sec = 8.0

    gateway_url, url_err = validate_gateway_url(raw_gateway, allow_insecure_http)
    if url_err or not gateway_url:
        decision = "allow" if fail_open else "deny"
        return emit_decision(decision, f"[Poligin Config Error] {url_err}")

    # Collect sanitized operations to check against Enterprise Gateway
    ws_resolved = resolve_workspace_root(inv["workspace_dir"])
    if inv["action"] == "execute_command":
        shell_ops = extract_shell_operations(inv["command_str"], workspace_dir=ws_resolved)
        gw_targets = [(op["action"], op["resource"]) for op in shell_ops]
    else:
        gw_targets = [(inv["action"], r_path) for r_path in inv["resources"]]

    args = inv["args"]
    tenant = sanitize_header_value(os.environ.get("POLIGIN_TENANT", "acme"), "acme")
    user_id = sanitize_header_value(os.environ.get("POLIGIN_USER", "copilot-user"), "copilot-user")
    auth_token = sanitize_header_value(os.environ.get("POLIGIN_AUTH_TOKEN", ""), "")

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Tenant-Id": tenant,
        "X-Agent-Id": "github-copilot-hook",
        "X-Session-Id": sanitize_header_value(inv["session_id"], "default"),
    }
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"

    parsed_gw = urllib.parse.urlsplit(gateway_url)
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if parsed_gw.hostname and is_loopback_host(parsed_gw.hostname)
        else urllib.request.build_opener()
    )

    worst_decision = "allow"
    worst_message = "[Poligin ALLOW] Evaluated by Poligin Zero-Trust Engine"

    for gw_action, gw_resource in gw_targets:
        if send_tool_args:
            desc = sanitize_header_value(str(args.get("description") or ""))[:max_arg_chars]
            prompt_summary = desc or f"Copilot preToolUse check: {gw_action} on {gw_resource}"
            outgoing_args = sanitize_args_for_opt_in(args, max_arg_chars)
        else:
            prompt_summary = f"Copilot preToolUse check: {gw_action} on {gw_resource}"
            outgoing_args = {}

        eval_body = json.dumps(
            {
                "user": user_id,
                "tenant": tenant,
                "agent": "github-copilot-hook",
                "session_id": inv["session_id"],
                "roles": roles,
                "groups": groups,
                "action": gw_action,
                "resource": gw_resource,
                "prompt": prompt_summary,
                "arguments": outgoing_args,
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            url=f"{gateway_url}/api/v1/prompts/evaluate",
            data=eval_body,
            headers=headers,
            method="POST",
        )

        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                resp_bytes = resp.read(262144)
            data = json.loads(resp_bytes.decode("utf-8", errors="replace"))
            if not isinstance(data, dict):
                raise ValueError("Gateway response is not a JSON object")
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            err_type = type(exc).__name__
            if fail_open:
                return emit_decision(
                    "allow",
                    f"Poligin Gateway unavailable ({err_type}); allowed because POLIGIN_FAIL_OPEN=true",
                )
            return emit_decision(
                "deny",
                f"Poligin Gateway unavailable ({err_type}) and POLIGIN_FAIL_OPEN=false",
            )

        allowed = bool(data.get("allowed", False))
        effect = str(data.get("effect") or "").strip().upper()
        reason = str(data.get("reason") or "Evaluated by Poligin Zero-Trust Engine").strip()
        rule_id = str(data.get("rule_id") or "").strip()

        if allowed:
            dec = "allow"
        elif effect in ("REQUIRE_APPROVAL", "CHALLENGE"):
            dec = "ask"
        else:
            dec = "deny"

        badge = effect or dec.upper()
        suffix = f" (rule: {rule_id})" if rule_id else ""
        msg = f"[Poligin {badge}] {reason}{suffix}"
        if _decision_rank(dec) >= _decision_rank(worst_decision):
            worst_decision = dec
            worst_message = msg
        if dec == "deny":
            break

    return emit_decision(worst_decision, worst_message)


if __name__ == "__main__":
    sys.exit(main())
