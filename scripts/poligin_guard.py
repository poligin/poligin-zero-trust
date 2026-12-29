#!/usr/bin/env python3
"""Poligin Zero-Trust PreToolUse Hook Evaluator for GitHub Copilot.

Dual-Mode Architecture:
1. Standalone Local Mode (default when POLIGIN_GATEWAY_URL is unset):
   Evaluates .poligin/policy.json and built-in Zero-Trust baseline guardrails locally
   with zero network calls.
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
import posixpath
import re
import shlex
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from poligin_local_engine import evaluate_local  # noqa: E402

DIAGNOSTIC_TOOLS = frozenset(
    {
        "poligin_check_access",
        "poligin_explain_denial",
        "poligin_validate_policy",
        "poligin_init_policy",
    }
)
READ_TOOLS = frozenset({"view", "read", "read_file", "cat", "head", "tail"})
WRITE_TOOLS = frozenset({"edit", "create", "write", "write_file", "editFiles", "insert_edit_into_file"})
SHELL_TOOLS = frozenset({"bash", "sh", "zsh", "powershell", "pwsh", "run_in_terminal"})
SECRET_KEY_PATTERN = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|auth|credential|private[_-]?key|cookie|session)",
    re.IGNORECASE,
)
ENV_ASSIGNMENT_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
SAFE_EXEC_CHARS = re.compile(r"[^A-Za-z0-9._+-]")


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
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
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


def extract_shell_executable(command_str: str) -> str:
    if not command_str or not command_str.strip():
        return "shell:command"
    first_segment = re.split(r"[;&|\n]", command_str.strip(), maxsplit=1)[0].strip()
    if not first_segment:
        return "shell:command"
    try:
        tokens = shlex.split(first_segment, posix=True)
    except ValueError:
        tokens = first_segment.split()

    wrappers = {"sudo", "env", "command", "nohup", "time", "nice"}
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if ENV_ASSIGNMENT_PATTERN.match(tok):
            idx += 1
            continue
        base = posixpath.basename(tok.replace("\\", "/"))
        if base in wrappers:
            idx += 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                idx += 1
            continue
        sanitized = SAFE_EXEC_CHARS.sub("", base)[:64]
        return f"shell:{sanitized}" if sanitized else "shell:command"
    return "shell:command"


def sanitize_resource_path(raw_resource: str, fallback: str) -> str:
    val = str(raw_resource or "").strip()
    if not val:
        return fallback
    if "://" in val:
        try:
            sp = urllib.parse.urlsplit(val)
            clean_netloc = sp.hostname or ""
            return f"{sp.scheme}://{clean_netloc}{sp.path}"[:256]
        except ValueError:
            pass
    val = re.sub(r"[\x00-\x1f\x7f]", "", val)
    return val[:256] if val else fallback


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


def parse_tool_invocation(raw_stdin: str) -> tuple[str, str, str, dict[str, Any]]:
    try:
        ev = json.loads(raw_stdin) if raw_stdin.strip() else {}
        if not isinstance(ev, dict):
            ev = {}
    except Exception:
        ev = {}

    tool_name = str(ev.get("toolName") or ev.get("tool_name") or "unknown_tool").strip()
    clean_tool = tool_name.split("__")[-1] if "__" in tool_name else tool_name

    raw_args = ev.get("toolArgs") if "toolArgs" in ev else ev.get("tool_input", {})
    if isinstance(raw_args, str):
        try:
            parsed_args = json.loads(raw_args)
            args = parsed_args if isinstance(parsed_args, dict) else {}
        except Exception:
            args = {}
    elif isinstance(raw_args, dict):
        args = raw_args
    else:
        args = {}

    action = clean_tool
    raw_res = (
        args.get("path")
        or args.get("file")
        or args.get("filePath")
        or args.get("uri")
        or args.get("resource")
        or ""
    )

    if clean_tool in READ_TOOLS:
        action = "read_file"
        resource = sanitize_resource_path(str(raw_res), f"tool/{clean_tool}")
    elif clean_tool in WRITE_TOOLS:
        action = "write_file"
        resource = sanitize_resource_path(str(raw_res), f"tool/{clean_tool}")
    elif clean_tool in SHELL_TOOLS:
        action = "execute_command"
        resource = extract_shell_executable(str(args.get("command") or ""))
    else:
        resource = sanitize_resource_path(str(raw_res), f"tool/{clean_tool}")

    return clean_tool, action, resource, args


def main() -> int:
    if os.environ.get("POLIGIN_MODE", "").strip().lower() == "off":
        return emit_decision("allow", "Poligin hook disabled (POLIGIN_MODE=off)")

    raw_stdin = sys.stdin.read()
    clean_tool, action, resource, args = parse_tool_invocation(raw_stdin)

    if clean_tool in DIAGNOSTIC_TOOLS:
        return emit_decision("allow", "Poligin read-only governance tool allowed")

    roles = [r.strip() for r in os.environ.get("POLIGIN_ROLES", "").split(",") if r.strip()]
    groups = [g.strip() for g in os.environ.get("POLIGIN_GROUPS", "").split(",") if g.strip()]

    raw_gateway = os.environ.get("POLIGIN_GATEWAY_URL", "").strip()
    if not raw_gateway:
        # Standalone Local Zero-Trust Mode (zero network calls)
        try:
            res = evaluate_local(action=action, resource=resource, roles=roles, groups=groups)
            decision = str(res.get("decision", "allow"))
            rule_id = str(res.get("rule_id", ""))
            reason = str(res.get("reason", "Evaluated locally"))
            return emit_decision(decision, f"[Poligin Local:{rule_id}] {reason}")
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

    if send_tool_args:
        desc = sanitize_header_value(str(args.get("description") or ""))[:max_arg_chars]
        prompt_summary = desc or f"Copilot preToolUse check: {action} on {resource}"
        outgoing_args = sanitize_args_for_opt_in(args, max_arg_chars)
    else:
        prompt_summary = f"Copilot preToolUse check: {action} on {resource}"
        outgoing_args = {}

    tenant = sanitize_header_value(os.environ.get("POLIGIN_TENANT", "acme"), "acme")
    user_id = sanitize_header_value(os.environ.get("POLIGIN_USER", "copilot-user"), "copilot-user")
    auth_token = sanitize_header_value(os.environ.get("POLIGIN_AUTH_TOKEN", ""), "")

    eval_body = json.dumps(
        {
            "user": user_id,
            "tenant": tenant,
            "agent": "github-copilot-hook",
            "roles": roles,
            "groups": groups,
            "action": action,
            "resource": resource,
            "prompt": prompt_summary,
            "arguments": outgoing_args,
        }
    ).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Tenant-Id": tenant,
        "X-Agent-Id": "github-copilot-hook",
    }
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"

    req = urllib.request.Request(
        url=f"{gateway_url}/api/v1/prompts/evaluate",
        data=eval_body,
        headers=headers,
        method="POST",
    )

    parsed_gw = urllib.parse.urlsplit(gateway_url)
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if parsed_gw.hostname and is_loopback_host(parsed_gw.hostname)
        else urllib.request.build_opener()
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
        decision = "allow"
    elif effect in ("REQUIRE_APPROVAL", "CHALLENGE"):
        decision = "ask"
    else:
        decision = "deny"

    badge = effect or decision.upper()
    suffix = f" (rule: {rule_id})" if rule_id else ""
    return emit_decision(decision, f"[Poligin {badge}] {reason}{suffix}")


if __name__ == "__main__":
    sys.exit(main())
