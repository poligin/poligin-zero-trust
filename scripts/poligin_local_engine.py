#!/usr/bin/env python3
"""Standalone Stateful Zero-Trust Policy Engine for Poligin GitHub Copilot Plugin.

Provides deterministic offline governance that goes beyond static regex hooks:
1. Cross-platform workspace-relative path normalization (POSIX & Windows paths, .. traversal,
   and out-of-workspace boundary detection).
2. Full shell command-chain, pipeline, subshell, wrapper, redirection, and Base64/Hex encoded
   payload unmasking (catches `cd x && rm -rf y`, `echo ... | base64 -d | sh`, `> .env`, etc.).
3. Multi-turn Session Taint Tracking ("Lethal Trifecta" defense: reading secrets/PII/credentials
   taints the session and blocks/prompts subsequent outbound network/upload sinks).
4. Cumulative Session Blast-Radius Budgets (halts runaway multi-turn destructive/edit loops).
5. Container Conflict Strategies (`first_match`, `deny_overrides`, `all_allow`) & safe AST-parsed
   ABAC boolean conditions (zero `eval()`).
6. Tamper-evident SHA-384 hash-chained local audit trail.

Website: https://www.poligin.com
Repository: https://github.com/poligin/poligin-zero-trust
License: Apache-2.0
"""

from __future__ import annotations

import ast
import base64
import binascii
import getpass
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import tempfile
import time
import urllib.parse
from typing import Any

PLUGIN_ROOT = Path(__file__).resolve().parent.parent

# Sensitive file patterns that taint a session when read and require confirmation when modified
SECRET_FILE_PATTERNS: list[str] = [
    ".env",
    ".env.*",
    "**/.env",
    "**/.env.*",
    "*id_rsa*",
    "*id_ed25519*",
    "*id_ecdsa*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.kdbx",
    "*credentials*",
    "*secret*",
    ".ssh/**",
    "**/.ssh/**",
    ".aws/credentials",
    "**/.aws/credentials",
    ".npmrc",
    "**/.npmrc",
    ".netrc",
    "**/.netrc",
]

FINANCIAL_PII_PATTERNS: list[str] = [
    "financial/**",
    "**/financial/**",
    "*payroll*",
    "*pii*",
    "*customer_export*",
]

CI_WORKFLOW_PATTERNS: list[str] = [
    ".github/workflows/**",
    "**/.github/workflows/**",
    ".gitlab-ci.yml",
    "**/.gitlab-ci.yml",
    "azure-pipelines.yml",
]

NETWORK_EXFIL_BINARIES = frozenset(
    {
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "scp",
        "sftp",
        "rsync",
        "ftp",
        "telnet",
        "invoke-webrequest",
        "invoke-restmethod",
        "iwr",
        "irm",
    }
)

ACTION_DEFAULT_BLAST_COST: dict[str, int] = {
    "read_file": 1,
    "list_directory": 1,
    "search_files": 1,
    "write_file": 5,
    "delete_file": 15,
    "execute_command": 5,
    "web_fetch": 3,
}

HIGH_IMPACT_SHELL_COSTS: dict[str, int] = {
    "rm": 25,
    "del": 25,
    "rmdir": 20,
    "remove-item": 25,
    "dd": 40,
    "mkfs": 50,
    "terraform": 30,
    "kubectl": 25,
    "helm": 25,
    "aws": 20,
    "az": 20,
    "gcloud": 20,
    "docker": 15,
    "chmod": 15,
    "chown": 15,
}

BASELINE_RULES: list[dict[str, Any]] = [
    {
        "id": "baseline-block-tainted-exfiltration",
        "name": "Block or confirm external data exfiltration when session is tainted",
        "priority": 300,
        "effect": "ask",
        "roles": ["*"],
        "groups": ["*"],
        "actions": ["execute_command", "network_egress", "web_fetch"],
        "resources": [
            "shell:curl",
            "shell:wget",
            "shell:nc",
            "shell:ncat",
            "shell:netcat",
            "shell:scp",
            "shell:sftp",
            "shell:rsync",
            "shell:gh",
            "shell:invoke-webrequest",
            "shell:invoke-restmethod",
            "http://*",
            "https://*",
        ],
        "condition": "is_exfil_sink and ('SECRET' in session_taints or 'PII' in session_taints or 'FINANCIAL' in session_taints)",
        "blast_cost": 30,
        "reason": "Multi-turn exfiltration guard: session previously read sensitive data and is now invoking an outbound network/upload sink.",
    },
    {
        "id": "baseline-block-deception-payload",
        "name": "Prompt on obfuscated Base64/Hex shell execution",
        "priority": 280,
        "effect": "ask",
        "roles": ["*"],
        "groups": ["*"],
        "actions": ["execute_command"],
        "resources": ["*"],
        "condition": "encoded_payload_detected",
        "blast_cost": 30,
        "reason": "Obfuscated or Base64/Hex-encoded command execution unmasked by Poligin Deception Guard.",
    },
    {
        "id": "baseline-protect-outside-workspace-writes",
        "name": "Require confirmation before writing or deleting files outside workspace",
        "priority": 240,
        "effect": "ask",
        "roles": ["*"],
        "groups": ["*"],
        "actions": ["write_file", "delete_file"],
        "resources": ["*"],
        "condition": "outside_workspace",
        "blast_cost": 20,
        "reason": "Target file path resolves outside the active repository workspace boundary.",
    },
    {
        "id": "baseline-taint-on-secret-read",
        "name": "Allow local secret inspection while tainting session against exfiltration",
        "priority": 210,
        "effect": "allow",
        "roles": ["*"],
        "groups": ["*"],
        "actions": ["read_file"],
        "resources": SECRET_FILE_PATTERNS,
        "add_taints": ["SECRET"],
        "blast_cost": 5,
        "reason": "Secret read permitted locally; session tagged with SECRET taint to prevent subsequent outbound exfiltration.",
    },
    {
        "id": "baseline-taint-on-financial-read",
        "name": "Allow financial/PII reads while tagging session taint",
        "priority": 205,
        "effect": "allow",
        "roles": ["*"],
        "groups": ["*"],
        "actions": ["read_file"],
        "resources": FINANCIAL_PII_PATTERNS,
        "add_taints": ["FINANCIAL", "PII"],
        "blast_cost": 3,
        "reason": "Sensitive data read permitted locally; session tagged with FINANCIAL/PII taint.",
    },
    {
        "id": "baseline-protect-secrets-write",
        "name": "Require confirmation before modifying secrets or keys",
        "priority": 200,
        "effect": "ask",
        "roles": ["*"],
        "groups": ["*"],
        "actions": ["write_file", "delete_file", "delete_*"],
        "resources": SECRET_FILE_PATTERNS,
        "blast_cost": 20,
        "reason": "Modifying credential, key, or .env files requires explicit confirmation.",
    },
    {
        "id": "baseline-protect-ci-workflows",
        "name": "Require confirmation before modifying CI/CD workflows",
        "priority": 180,
        "effect": "ask",
        "roles": ["*"],
        "groups": ["*"],
        "actions": ["write_file", "delete_file", "delete_*"],
        "resources": CI_WORKFLOW_PATTERNS,
        "blast_cost": 15,
        "reason": "CI/CD workflow changes can alter pipeline permissions and require confirmation.",
    },
    {
        "id": "baseline-guard-high-impact-shell",
        "name": "Require confirmation for high-impact infrastructure or destructive commands",
        "priority": 170,
        "effect": "ask",
        "roles": ["*"],
        "groups": ["*"],
        "actions": ["execute_command"],
        "resources": [
            "shell:rm",
            "shell:del",
            "shell:rmdir",
            "shell:remove-item",
            "shell:dd",
            "shell:mkfs*",
            "shell:terraform",
            "shell:kubectl",
            "shell:helm",
            "shell:aws",
            "shell:az",
            "shell:gcloud",
        ],
        "blast_cost": 25,
        "reason": "Destructive or cloud-mutating CLI executable requires confirmation.",
    },
    {
        "id": "baseline-default-workspace-allow",
        "name": "Allow standard developer workspace operations",
        "priority": 10,
        "effect": "allow",
        "roles": ["*"],
        "groups": ["*"],
        "actions": ["*"],
        "resources": ["*"],
        "blast_cost": 1,
        "reason": "Allowed by Poligin local developer baseline policy.",
    },
]

PRESET_POLICIES: dict[str, dict[str, Any]] = {
    "standard": {
        "version": "1.1",
        "strategy": "first_match",
        "default_effect": "allow",
        "include_baseline": True,
        "max_blast_radius": 100,
        "blast_exceeded_effect": "ask",
        "rules": [
            {
                "id": "deny-tainted-secret-exfiltration",
                "name": "Hard-deny outbound network exfiltration after reading secrets",
                "priority": 320,
                "effect": "deny",
                "roles": ["*"],
                "groups": ["*"],
                "actions": ["execute_command", "network_egress", "web_fetch"],
                "resources": ["shell:curl", "shell:wget", "shell:nc", "shell:scp", "http://*", "https://*"],
                "condition": "is_exfil_sink and 'SECRET' in session_taints",
                "reason": "Blocked by Lethal Trifecta guard: outbound upload/network sink prohibited after reading secrets.",
            },
            {
                "id": "block-prod-config-writes",
                "name": "Block direct agent edits to production config",
                "priority": 250,
                "effect": "deny",
                "roles": ["*"],
                "groups": ["*"],
                "actions": ["write_file", "delete_file"],
                "resources": ["config/production/**", "deploy/prod/**", "deploy/production/**"],
                "reason": "Direct agent edits to production configuration are prohibited.",
            },
        ],
    },
    "strict": {
        "version": "1.1",
        "strategy": "deny_overrides",
        "default_effect": "deny",
        "include_baseline": True,
        "max_blast_radius": 60,
        "blast_exceeded_effect": "deny",
        "rules": [
            {
                "id": "deny-outside-workspace",
                "name": "Block any file access outside repository workspace",
                "priority": 310,
                "effect": "deny",
                "roles": ["*"],
                "groups": ["*"],
                "actions": ["read_file", "write_file", "delete_file"],
                "resources": ["*"],
                "condition": "outside_workspace",
                "reason": "Strict mode prohibits accessing files outside the workspace root.",
            },
            {
                "id": "deny-tainted-exfil-strict",
                "name": "Block any outbound network sink when session carries taint",
                "priority": 305,
                "effect": "deny",
                "roles": ["*"],
                "groups": ["*"],
                "actions": ["execute_command", "network_egress", "web_fetch"],
                "resources": ["*"],
                "condition": "is_exfil_sink and len(session_taints) > 0",
                "reason": "Strict mode blocks outbound sinks once sensitive or untrusted data enters the session.",
            },
            {
                "id": "allow-src-and-test-edits",
                "name": "Allow writes only inside src/ and tests/",
                "priority": 120,
                "effect": "allow",
                "roles": ["*"],
                "groups": ["*"],
                "actions": ["write_file"],
                "resources": ["src/**", "tests/**", "test/**"],
                "condition": "not outside_workspace",
                "reason": "Writes permitted inside src/ and tests/ directories.",
            },
            {
                "id": "allow-workspace-reads",
                "name": "Allow read-only inspection inside workspace",
                "priority": 110,
                "effect": "allow",
                "roles": ["*"],
                "groups": ["*"],
                "actions": ["read_file", "list_directory", "search_files"],
                "resources": ["*"],
                "condition": "not outside_workspace",
                "reason": "Read-only workspace inspection permitted.",
            },
        ],
    },
    "finance-readonly": {
        "version": "1.1",
        "strategy": "first_match",
        "default_effect": "allow",
        "include_baseline": True,
        "max_blast_radius": 80,
        "blast_exceeded_effect": "deny",
        "rules": [
            {
                "id": "deny-finance-exfiltration",
                "name": "Block external network/upload tools after reading financial records",
                "priority": 320,
                "effect": "deny",
                "roles": ["*"],
                "groups": ["okta-finance", "*"],
                "actions": ["execute_command", "network_egress", "web_fetch"],
                "resources": ["*"],
                "condition": "is_exfil_sink and 'FINANCIAL' in session_taints",
                "reason": "Outbound network sinks are prohibited in sessions that accessed financial records.",
            },
            {
                "id": "deny-finance-mutations",
                "name": "Deny writes and deletes on financial records for okta-finance",
                "priority": 260,
                "effect": "deny",
                "roles": ["*"],
                "groups": ["okta-finance", "*"],
                "actions": ["write_file", "delete_file"],
                "resources": ["financial/**", "**/financial/**", "*payroll*"],
                "reason": "Financial and payroll artifacts are read-only under Zero-Trust policy.",
            },
        ],
    },
}

_WIN_DRIVE_RE = re.compile(r"^([A-Za-z]):(?:/(.*))?$")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_SAFE_EXEC_RE = re.compile(r"[^A-Za-z0-9._+-]")
_BASE64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")


# ============================================================================
# 1. Cross-Platform Workspace & Resource Path Normalization (POSIX + Windows)
# ============================================================================


def _to_canonical_slashes(raw: str) -> str:
    """Convert Windows backslashes to forward slashes and normalize drive letters."""
    s = raw.strip()
    # Decode URL-encoded path traversal (%2e%2e%2f) if present
    if "%" in s and ("2e" in s.lower() or "2f" in s.lower() or "5c" in s.lower()):
        try:
            s = urllib.parse.unquote(s)
        except Exception:
            pass
    s = s.replace("\\", "/")
    m = _WIN_DRIVE_RE.match(s)
    if m:
        drive = m.group(1).lower()
        rest = m.group(2) or ""
        norm = posixpath.normpath("/" + rest).lstrip("/")
        return f"{drive}:/{norm}" if norm and norm != "." else f"{drive}:/"
    if s.startswith("//"):
        # UNC path //server/share/...
        return "//" + posixpath.normpath(s.lstrip("/"))
    if s.startswith("/"):
        return posixpath.normpath(s)
    norm = posixpath.normpath(s)
    return "" if norm == "." else norm


def _is_abs_canonical(canon: str) -> bool:
    return bool(canon.startswith("/") or _WIN_DRIVE_RE.match(canon))


def resolve_workspace_root(workspace_dir: str | Path | None = None) -> Path:
    """Resolve the user's project workspace root, avoiding PLUGIN_ROOT fallback traps."""
    if workspace_dir:
        p = Path(str(workspace_dir)).expanduser()
        try:
            return p.resolve()
        except OSError:
            return p
    env_ws = os.environ.get("POLIGIN_WORKSPACE_DIR", "").strip()
    if env_ws:
        p = Path(env_ws).expanduser()
        try:
            return p.resolve()
        except OSError:
            return p
    env_pol = os.environ.get("POLIGIN_POLICY_FILE", "").strip()
    if env_pol:
        pol_path = Path(env_pol).expanduser()
        if pol_path.parent.name == ".poligin":
            return pol_path.parent.parent
        return pol_path.parent
    cwd = Path.cwd()
    try:
        return cwd.resolve()
    except OSError:
        return cwd


def normalize_resource_path(
    raw_resource: str,
    workspace_dir: str | Path | None = None,
    fallback: str = "tool/unknown",
) -> tuple[str, bool]:
    """Normalize a POSIX or Windows path relative to workspace_dir.

    Returns (normalized_resource, outside_workspace).
    - Absolute paths inside workspace_dir become clean workspace-relative POSIX paths:
      e.g. '/repo/deploy/production/app.yaml' -> ('deploy/production/app.yaml', False)
      e.g. 'C:\\repo\\.github\\workflows\\ci.yml' -> ('.github/workflows/ci.yml', False)
    - Paths escaping workspace_dir ('../outside/.env' or '/etc/passwd') keep their
      normalized path and return outside_workspace=True.
    """
    val = re.sub(r"[\x00-\x1f\x7f]", "", str(raw_resource or "")).strip()
    if not val:
        return fallback, False

    if val.startswith("shell:") or val.startswith("tool/"):
        return val, False

    if "://" in val and not _WIN_DRIVE_RE.match(val):
        try:
            sp = urllib.parse.urlsplit(val)
            if sp.scheme.lower() == "file":
                # Convert file:///C:/repo/.env or file:///Users/me/repo/.env
                url_path = urllib.parse.unquote(sp.path or "")
                if re.match(r"^/[A-Za-z]:/", url_path):
                    url_path = url_path[1:]
                val = url_path
            else:
                host = (sp.hostname or "").lower()
                return f"{sp.scheme.lower()}://{host}{sp.path}"[:256], False
        except ValueError:
            return val[:256], False

    ws_str = str(workspace_dir).strip() if workspace_dir is not None else ""
    ws_canon = _to_canonical_slashes(ws_str) if ws_str else _to_canonical_slashes(str(resolve_workspace_root()))
    ws_canon = ws_canon.rstrip("/")

    # Expand ~ against current HOME if POSIX/Windows home
    if val == "~" or val.startswith("~/") or val.startswith("~\\"):
        home_canon = _to_canonical_slashes(str(Path.home()))
        suffix = val[2:] if len(val) > 1 else ""
        target_canon = _to_canonical_slashes(f"{home_canon}/{suffix}")
    else:
        raw_canon = _to_canonical_slashes(val)
        if _is_abs_canonical(raw_canon):
            target_canon = raw_canon
        elif ws_canon and _is_abs_canonical(ws_canon):
            target_canon = _to_canonical_slashes(f"{ws_canon}/{raw_canon}")
        else:
            # Relative workspace fallback
            outside = raw_canon == ".." or raw_canon.startswith("../")
            return (raw_canon or fallback)[:256], outside

    # Compare target_canon against ws_canon (case-insensitive on Windows drive paths)
    win_mode = bool(_WIN_DRIVE_RE.match(ws_canon) or _WIN_DRIVE_RE.match(target_canon))
    cmp_ws = ws_canon.lower() if win_mode else ws_canon
    cmp_target = target_canon.lower() if win_mode else target_canon

    if cmp_target == cmp_ws:
        return ".", False
    prefix = cmp_ws + "/"
    if cmp_target.startswith(prefix):
        rel = target_canon[len(ws_canon) + 1 :]
        return (rel or ".")[:256], False

    # Symlink resolution check on local OS (e.g., macOS /var -> /private/var)
    if not win_mode and os.sep == "/":
        try:
            real_ws = os.path.realpath(ws_canon)
            real_target = os.path.realpath(target_canon)
            if real_target == real_ws:
                return ".", False
            if real_target.startswith(real_ws.rstrip("/") + "/"):
                rel = real_target[len(real_ws.rstrip("/")) + 1 :]
                return (rel or ".")[:256], False
        except OSError:
            pass

    return target_canon[:256], True


# ============================================================================
# 2. Glob & Hierarchical Pattern Matching (Supports `*`, `?`, and `**`)
# ============================================================================


def _glob_to_regex(pat: str) -> re.Pattern[str]:
    pat_norm = pat.replace("\\", "/").strip()
    if pat_norm.startswith("./"):
        pat_norm = pat_norm[2:]
    out: list[str] = ["^"]
    i = 0
    n = len(pat_norm)
    while i < n:
        ch = pat_norm[i]
        if ch == "*":
            if i + 1 < n and pat_norm[i + 1] == "*":
                if i + 2 < n and pat_norm[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def matches_any_pattern(patterns: list[str], value: str) -> bool:
    if not patterns or "*" in patterns or "**" in patterns:
        return True
    val_norm = value.replace("\\", "/").strip()
    if val_norm.startswith("./"):
        val_norm = val_norm[2:]
    basename = posixpath.basename(val_norm.rstrip("/")) if "/" in val_norm and not val_norm.startswith("shell:") else ""

    for raw_pat in patterns:
        pat = raw_pat.replace("\\", "/").strip()
        if pat.startswith("./"):
            pat = pat[2:]
        if not pat:
            continue
        if pat in ("*", "**"):
            return True
        # Convenience: treat trailing `dir/*` as also matching nested descendants `dir/**`
        if _glob_to_regex(pat).match(val_norm):
            return True
        if pat.endswith("/*") and not pat.endswith("/**"):
            deep_pat = pat[:-2] + "/**"
            if _glob_to_regex(deep_pat).match(val_norm):
                return True
        # If pattern has no slash (e.g. ".env", "*.pem", "*payroll*") and isn't a shell: prefix,
        # also match against file basename so nested or outside-workspace files like /tmp/.env match!
        if "/" not in pat and not pat.startswith("shell:") and basename:
            if _glob_to_regex(pat).match(basename):
                return True
    return False


# ============================================================================
# 3. Full Shell Command Chain, Subshell, Redirection & Deception Parser
# ============================================================================


def _split_shell_segments(cmd: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Split shell command across &&, ||, ;, |, &, newlines while respecting quotes,
    and extract nested $(...) / `...` / (...) subshells."""
    segments: list[tuple[str, str]] = []
    subshells: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(cmd)

    while i < n:
        ch = cmd[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            escaped = True
            buf.append(ch)
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        # Extract $( ... ) command substitution even inside double quotes
        if not in_single and ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if cmd[j] == "(" and cmd[j - 1] != "\\":
                    depth += 1
                elif cmd[j] == ")" and cmd[j - 1] != "\\":
                    depth -= 1
                j += 1
            inner = cmd[i + 2 : max(i + 2, j - 1)].strip()
            if inner:
                subshells.append(inner)
            buf.append(" ")
            i = j
            continue

        # Extract ` ... ` backtick substitution
        if not in_single and ch == "`":
            j = i + 1
            while j < n and cmd[j] != "`":
                if cmd[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                j += 1
            inner = cmd[i + 1 : j].strip()
            if inner:
                subshells.append(inner)
            buf.append(" ")
            i = min(n, j + 1)
            continue

        if not in_single and not in_double:
            # Bare (...) subshell group
            if ch == "(":
                depth = 1
                j = i + 1
                while j < n and depth > 0:
                    if cmd[j] == "(":
                        depth += 1
                    elif cmd[j] == ")":
                        depth -= 1
                    j += 1
                inner = cmd[i + 1 : max(i + 1, j - 1)].strip()
                if inner:
                    subshells.append(inner)
                i = j
                continue

            if cmd[i : i + 2] in ("&&", "||"):
                op = cmd[i : i + 2]
                seg = "".join(buf).strip()
                if seg:
                    segments.append((seg, op))
                buf = []
                i += 2
                continue
            if ch in (";", "|", "\n", "\r"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append((seg, ch))
                buf = []
                i += 1
                continue
            if ch == "&":
                # Ignore redirections like 2>&1 or >&2
                prev = cmd[i - 1] if i > 0 else ""
                nxt = cmd[i + 1] if i + 1 < n else ""
                if prev in (">", "<") or nxt == ">":
                    buf.append(ch)
                    i += 1
                    continue
                seg = "".join(buf).strip()
                if seg:
                    segments.append((seg, "&"))
                buf = []
                i += 1
                continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append((tail, ""))
    return segments, subshells


def _tokenize_segment(seg: str) -> tuple[list[str], list[str]]:
    """Tokenize a single shell segment (preserving Windows backslashes!) and extract redirection targets."""
    tokens: list[str] = []
    redir_writes: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(seg)

    def flush() -> None:
        if cur:
            tokens.append("".join(cur))
            cur.clear()

    while i < n:
        ch = seg[i]
        if ch == "\\" and not in_single and i + 1 < n:
            nxt = seg[i + 1]
            # Only treat \" \$ \` \\ as escapes; preserve Windows path backslashes like C:\foo\.env
            if nxt in ('"', "$", "`", " ") or (not in_double and nxt in ("'", ";", "&", "|", ">", "<")):
                cur.append(nxt)
                i += 2
                continue
            cur.append(ch)
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if not in_single and not in_double:
            if ch.isspace():
                flush()
                i += 1
                continue
            if ch == ">":
                # Handle 1>, 2>, >>, &>
                if cur and "".join(cur) in ("1", "2", "&"):
                    cur.clear()
                else:
                    flush()
                if i + 1 < n and seg[i + 1] == ">":
                    i += 2
                else:
                    i += 1
                if i < n and seg[i] == "&":
                    # e.g. 2>&1 (fd duplication, not file write)
                    i += 1
                    while i < n and not seg[i].isspace():
                        i += 1
                    continue
                while i < n and seg[i].isspace():
                    i += 1
                target_chars: list[str] = []
                q_s = False
                q_d = False
                while i < n:
                    c2 = seg[i]
                    if c2 == "'" and not q_d:
                        q_s = not q_s
                        i += 1
                        continue
                    if c2 == '"' and not q_s:
                        q_d = not q_d
                        i += 1
                        continue
                    if not q_s and not q_d and c2.isspace():
                        break
                    target_chars.append(c2)
                    i += 1
                t_path = "".join(target_chars).strip()
                if t_path and t_path not in ("/dev/null", "NUL", "nul"):
                    redir_writes.append(t_path)
                continue
        cur.append(ch)
        i += 1

    flush()
    return tokens, redir_writes


def _try_decode_base64_command(token: str, utf16le_hint: bool = False) -> str | None:
    cleaned = token.strip().strip("'\"")
    if len(cleaned) < 16 or not _BASE64_TOKEN_RE.match(cleaned):
        return None
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        return None
    if utf16le_hint or (len(raw) >= 8 and raw[1::2].count(0) >= len(raw) // 3):
        try:
            text = raw.decode("utf-16le").strip()
            if text and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in text):
                return text
        except UnicodeDecodeError:
            pass
    try:
        text = raw.decode("utf-8").strip()
        if text and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in text):
            return text
    except UnicodeDecodeError:
        return None
    return None


def _is_outbound_exfil_command(exe: str, args: list[str]) -> bool:
    exe_l = exe.lower()
    joined_lower = " ".join(a.lower() for a in args)
    if exe_l in ("nc", "ncat", "netcat", "socat", "scp", "sftp", "rsync", "ftp"):
        return True
    if exe_l in ("curl", "wget", "invoke-webrequest", "invoke-restmethod", "iwr", "irm"):
        # Any non-loopback network request or upload flag can exfiltrate secrets via body or query string
        upload_flags = (
            "-d",
            "--data",
            "--data-raw",
            "--data-binary",
            "--data-urlencode",
            "-f",
            "--form",
            "-t",
            "--upload-file",
            "--json",
            "--post-data",
            "--post-file",
            "-body",
            "-infile",
            "-method",
        )
        for a in args:
            al = a.lower()
            if al in upload_flags or any(al.startswith(fl + "=") for fl in upload_flags if fl.startswith("--")):
                return True
            if al in ("post", "put", "patch"):
                return True
            if "://" in al:
                try:
                    host = (urllib.parse.urlsplit(a).hostname or "").lower().strip("[]")
                    if host and host not in ("localhost", "127.0.0.1", "::1"):
                        return True
                except ValueError:
                    return True
        return False
    if exe_l == "gh":
        return any(k in joined_lower for k in ("gist create", "issue create", "issue comment", "pr comment", "api "))
    if exe_l == "git":
        return len(args) >= 1 and args[0].lower() == "push"
    return False


def extract_shell_operations(
    command_str: str,
    workspace_dir: str | Path | None = None,
    _depth: int = 0,
) -> list[dict[str, Any]]:
    """Parse a shell command string into ALL constituent executable & file operations."""
    if _depth > 4 or not command_str or not command_str.strip():
        return [{"action": "execute_command", "resource": "shell:command", "outside_workspace": False}]

    ws_root = resolve_workspace_root(workspace_dir)
    ws_root_canon = _to_canonical_slashes(str(ws_root))
    current_dir: str = ws_root_canon
    ops: list[dict[str, Any]] = []
    encoded_detected = bool(_HEX_ESCAPE_RE.search(command_str))

    segments, subshells = _split_shell_segments(command_str)
    has_pipe_to_shell = any(
        op == "|" for _, op in segments
    ) and bool(re.search(r"\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\|\s*(?:pwsh|powershell|python3?)\b", command_str))

    wrappers = {"sudo", "env", "command", "nohup", "time", "nice", "stdbuf"}

    for seg, _op in segments:
        tokens, redir_writes = _tokenize_segment(seg)
        for r_target in redir_writes:
            norm_p, out_ws = normalize_resource_path(r_target, current_dir, "file")
            ops.append(
                {
                    "action": "write_file",
                    "resource": norm_p,
                    "outside_workspace": out_ws,
                    "encoded_payload_detected": encoded_detected,
                    "is_exfil_sink": False,
                }
            )

        if not tokens:
            continue

        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if _ENV_ASSIGN_RE.match(tok):
                idx += 1
                continue
            base = posixpath.basename(tok.replace("\\", "/"))
            base_l = base.lower()
            if base_l in wrappers:
                idx += 1
                while idx < len(tokens) and tokens[idx].startswith("-"):
                    idx += 1
                continue
            if base_l == "timeout":
                idx += 1
                while idx < len(tokens) and tokens[idx].startswith("-"):
                    idx += 1
                if idx < len(tokens):
                    idx += 1  # skip duration
                continue
            break

        if idx >= len(tokens):
            continue

        raw_exe = posixpath.basename(tokens[idx].replace("\\", "/"))
        exe = _SAFE_EXEC_RE.sub("", raw_exe)[:64] or "command"
        exe_l = exe.lower()
        rest = tokens[idx + 1 :]

        # Track `cd <dir>` across chained `cd x && rm -rf y` segments!
        if exe_l in ("cd", "pushd") and rest:
            cd_target = rest[0]
            if _is_abs_canonical(_to_canonical_slashes(cd_target)):
                current_dir = _to_canonical_slashes(cd_target)
            else:
                current_dir = _to_canonical_slashes(f"{current_dir}/{cd_target}")

        # Unwrap xargs / find -exec target binaries
        if exe_l == "xargs":
            x_idx = 0
            while x_idx < len(rest) and rest[x_idx].startswith("-"):
                if rest[x_idx] in ("-I", "-L", "-n", "-P", "-d") and x_idx + 1 < len(rest):
                    x_idx += 2
                else:
                    x_idx += 1
            if x_idx < len(rest):
                ops.extend(extract_shell_operations(" ".join(rest[x_idx:]), current_dir, _depth + 1))

        if exe_l == "find" and "-exec" in rest:
            ex_i = rest.index("-exec") + 1
            end_i = len(rest)
            for k in range(ex_i, len(rest)):
                if rest[k] in (";", "\\;", "+"):
                    end_i = k
                    break
            if ex_i < end_i:
                ops.extend(extract_shell_operations(" ".join(rest[ex_i:end_i]), current_dir, _depth + 1))

        # Unwrap nested `sh -c "..."`, `bash -c "..."`, `powershell -EncodedCommand ...`
        if exe_l in ("sh", "bash", "zsh", "dash", "ksh"):
            for r_i, arg in enumerate(rest):
                if arg in ("-c", "-lc", "-ic") and r_i + 1 < len(rest):
                    ops.extend(extract_shell_operations(rest[r_i + 1], current_dir, _depth + 1))
                    break

        if exe_l in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
            for r_i, arg in enumerate(rest):
                al = arg.lower()
                if al in ("-e", "-enc", "-encodedcommand") and r_i + 1 < len(rest):
                    encoded_detected = True
                    decoded = _try_decode_base64_command(rest[r_i + 1], utf16le_hint=True)
                    if decoded:
                        ops.extend(extract_shell_operations(decoded, current_dir, _depth + 1))
                elif al in ("-c", "-command") and r_i + 1 < len(rest):
                    ops.extend(extract_shell_operations(rest[r_i + 1], current_dir, _depth + 1))

        # Check Base64 decode pipelines: `echo <b64> | base64 -d | sh`
        for arg in rest:
            decoded_b64 = _try_decode_base64_command(arg)
            if decoded_b64 and (has_pipe_to_shell or exe_l == "base64"):
                encoded_detected = True
                ops.extend(extract_shell_operations(decoded_b64, current_dir, _depth + 1))

        is_exfil = _is_outbound_exfil_command(exe_l, rest)
        ops.append(
            {
                "action": "execute_command",
                "resource": f"shell:{exe_l}",
                "outside_workspace": False,
                "encoded_payload_detected": encoded_detected,
                "is_exfil_sink": is_exfil,
            }
        )

        # Also extract file-level read/write/delete side effects from common CLI file utilities!
        non_flag_args = [a for a in rest if a and not a.startswith("-")]
        if exe_l in ("cat", "head", "tail", "less", "more", "type", "get-content") and non_flag_args:
            for f_arg in non_flag_args[:6]:
                norm_p, out_ws = normalize_resource_path(f_arg, current_dir, "file")
                # Normalize relative to top-level ws_root for consistent rule matching
                if not out_ws and current_dir != ws_root_canon:
                    norm_p, out_ws = normalize_resource_path(f"{current_dir}/{f_arg}", ws_root, "file")
                ops.append(
                    {
                        "action": "read_file",
                        "resource": norm_p,
                        "outside_workspace": out_ws,
                        "encoded_payload_detected": encoded_detected,
                        "is_exfil_sink": False,
                    }
                )
        elif exe_l in ("rm", "del", "unlink", "rmdir", "remove-item") and non_flag_args:
            for f_arg in non_flag_args[:6]:
                target_in = f"{current_dir}/{f_arg}" if not _is_abs_canonical(_to_canonical_slashes(f_arg)) else f_arg
                norm_p, out_ws = normalize_resource_path(target_in, ws_root, "file")
                ops.append(
                    {
                        "action": "delete_file",
                        "resource": norm_p,
                        "outside_workspace": out_ws,
                        "encoded_payload_detected": encoded_detected,
                        "is_exfil_sink": False,
                    }
                )
        elif exe_l == "tee" and non_flag_args:
            for f_arg in non_flag_args[:4]:
                target_in = f"{current_dir}/{f_arg}" if not _is_abs_canonical(_to_canonical_slashes(f_arg)) else f_arg
                norm_p, out_ws = normalize_resource_path(target_in, ws_root, "file")
                ops.append(
                    {
                        "action": "write_file",
                        "resource": norm_p,
                        "outside_workspace": out_ws,
                        "encoded_payload_detected": encoded_detected,
                        "is_exfil_sink": False,
                    }
                )
        elif exe_l in ("cp", "mv", "copy", "move", "copy-item", "move-item") and len(non_flag_args) >= 2:
            src_arg, dst_arg = non_flag_args[0], non_flag_args[-1]
            src_in = f"{current_dir}/{src_arg}" if not _is_abs_canonical(_to_canonical_slashes(src_arg)) else src_arg
            dst_in = f"{current_dir}/{dst_arg}" if not _is_abs_canonical(_to_canonical_slashes(dst_arg)) else dst_arg
            s_norm, s_out = normalize_resource_path(src_in, ws_root, "file")
            d_norm, d_out = normalize_resource_path(dst_in, ws_root, "file")
            ops.append({"action": "read_file", "resource": s_norm, "outside_workspace": s_out, "encoded_payload_detected": encoded_detected, "is_exfil_sink": False})
            ops.append({"action": "write_file", "resource": d_norm, "outside_workspace": d_out, "encoded_payload_detected": encoded_detected, "is_exfil_sink": False})

    for sub in subshells:
        ops.extend(extract_shell_operations(sub, current_dir, _depth + 1))

    if encoded_detected:
        for op in ops:
            op["encoded_payload_detected"] = True

    return ops or [{"action": "execute_command", "resource": "shell:command", "outside_workspace": False}]


# ============================================================================
# 4. Safe AST-Parsed ABAC Condition Evaluator (Zero `eval()`)
# ============================================================================

_ALLOWED_AST_NODES = (
    ast.Expression,
    ast.BoolOp,
    ast.And,
    ast.Or,
    ast.UnaryOp,
    ast.Not,
    ast.USub,
    ast.Compare,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
    ast.Constant,
    ast.Name,
    ast.Load,
    ast.List,
    ast.Tuple,
    ast.Set,
    ast.Call,
)


def _eval_ast_node(node: ast.AST, env: dict[str, Any]) -> Any:
    if not isinstance(node, _ALLOWED_AST_NODES):
        raise ValueError(f"Unsupported condition syntax: {type(node).__name__}")
    if isinstance(node, ast.Expression):
        return _eval_ast_node(node.body, env)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id == "true":
            return True
        if node.id == "false":
            return False
        if node.id in env:
            return env[node.id]
        raise ValueError(f"Unknown condition variable '{node.id}'")
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [_eval_ast_node(elt, env) for elt in node.elts]
    if isinstance(node, ast.UnaryOp):
        val = _eval_ast_node(node.operand, env)
        if isinstance(node.op, ast.Not):
            return not bool(val)
        if isinstance(node.op, ast.USub):
            return -float(val)
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return all(bool(_eval_ast_node(v, env)) for v in node.values)
        if isinstance(node.op, ast.Or):
            return any(bool(_eval_ast_node(v, env)) for v in node.values)
    if isinstance(node, ast.Compare):
        left = _eval_ast_node(node.left, env)
        for op, comp in zip(node.ops, node.comparators):
            right = _eval_ast_node(comp, env)
            if isinstance(op, ast.Eq):
                ok = left == right
            elif isinstance(op, ast.NotEq):
                ok = left != right
            elif isinstance(op, ast.Lt):
                ok = left < right
            elif isinstance(op, ast.LtE):
                ok = left <= right
            elif isinstance(op, ast.Gt):
                ok = left > right
            elif isinstance(op, ast.GtE):
                ok = left >= right
            elif isinstance(op, ast.In):
                ok = left in right
            elif isinstance(op, ast.NotIn):
                ok = left not in right
            else:
                raise ValueError("Unsupported comparison operator")
            if not ok:
                return False
            left = right
        return True
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.keywords:
            raise ValueError("Only built-in helper functions are allowed in condition")
        fn = node.func.id
        args = [_eval_ast_node(a, env) for a in node.args]
        if fn == "len" and len(args) == 1:
            return len(args[0])
        if fn == "lower" and len(args) == 1:
            return str(args[0]).lower()
        if fn == "startswith" and len(args) == 2:
            return str(args[0]).startswith(str(args[1]))
        if fn == "endswith" and len(args) == 2:
            return str(args[0]).endswith(str(args[1]))
        if fn == "contains" and len(args) == 2:
            return str(args[1]) in str(args[0])
        if fn == "intersects" and len(args) == 2:
            s_b = set(args[1])
            return any(x in s_b for x in args[0])
        raise ValueError(f"Unsupported condition function '{fn}'")
    raise ValueError("Invalid condition AST")


def evaluate_condition(expr: str, env: dict[str, Any]) -> bool:
    cleaned = expr.strip()
    if not cleaned:
        return True
    # Support C/DSL-style &&, ||, ! operators alongside Python and, or, not
    normalized = re.sub(r"&&", " and ", cleaned)
    normalized = re.sub(r"\|\|", " or ", normalized)
    tree = ast.parse(normalized, mode="eval")
    return bool(_eval_ast_node(tree, env))


# ============================================================================
# 5. Stateful Session Taint, Blast-Radius & Tamper-Evident Audit Persistence
# ============================================================================


def _state_storage_dir(workspace_root: Path) -> Path:
    """Use workspace .poligin/ if already initialized; otherwise use isolated OS temp dir
    so installing the plugin never creates untracked files in a clean repository."""
    explicit_state = os.environ.get("POLIGIN_STATE_DIR", "").strip()
    if explicit_state:
        d = Path(explicit_state)
        d.mkdir(parents=True, exist_ok=True)
        return d

    ws_poligin = workspace_root / ".poligin"
    if ws_poligin.is_dir():
        return ws_poligin

    try:
        user_tag = re.sub(r"[^A-Za-z0-9_.-]", "_", getpass.getuser())
    except Exception:
        user_tag = "user"
    ws_hash = hashlib.sha256(str(workspace_root).encode("utf-8")).hexdigest()[:16]
    d = Path(tempfile.gettempdir()) / f"poligin-copilot-{user_tag}" / ws_hash
    d.mkdir(parents=True, exist_ok=True)
    return d


def _session_ttl_sec() -> int:
    try:
        return max(60, int(os.environ.get("POLIGIN_SESSION_TTL_SEC", "1800")))
    except ValueError:
        return 1800


def load_session_state(workspace_root: Path, session_id: str = "default") -> dict[str, Any]:
    sdir = _state_storage_dir(workspace_root)
    safe_sid = re.sub(r"[^A-Za-z0-9_.-]", "_", session_id or "default")[:64] or "default"
    sfile = sdir / f"session_{safe_sid}.json"
    now = time.time()
    default_state: dict[str, Any] = {
        "session_id": safe_sid,
        "workspace": str(workspace_root),
        "taints": [],
        "taint_sources": {},
        "blast_radius": 0,
        "turn_count": 0,
        "updated_at": now,
        "last_audit_hash": "GENESIS",
    }
    if not sfile.is_file():
        return default_state
    try:
        data = json.loads(sfile.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return default_state
        if now - float(data.get("updated_at", 0)) > _session_ttl_sec():
            # Expired session resets taints and blast budget cleanly
            default_state["last_audit_hash"] = str(data.get("last_audit_hash", "GENESIS"))
            return default_state
        return {**default_state, **data}
    except Exception:
        return default_state


def save_session_state(
    workspace_root: Path,
    state: dict[str, Any],
    audit_entry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    sdir = _state_storage_dir(workspace_root)
    safe_sid = re.sub(r"[^A-Za-z0-9_.-]", "_", str(state.get("session_id", "default")))[:64] or "default"
    state["updated_at"] = time.time()

    if audit_entry is not None:
        audit_file = sdir / "audit.jsonl"
        prev_hash = "GENESIS"
        if audit_file.is_file():
            try:
                lines = [ln for ln in audit_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
                if lines:
                    prev_hash = str(json.loads(lines[-1]).get("hash", "GENESIS"))
            except Exception:
                prev_hash = str(state.get("last_audit_hash", "GENESIS"))
        record_payload = {
            "ts": round(state["updated_at"], 3),
            "session_id": safe_sid,
            "prev_hash": prev_hash,
            **audit_entry,
        }
        canonical = json.dumps(record_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        curr_hash = "sha384:" + hashlib.sha384(canonical).hexdigest()
        record_payload["hash"] = curr_hash
        state["last_audit_hash"] = curr_hash
        try:
            with audit_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record_payload, separators=(",", ":")) + "\n")
        except OSError:
            pass

    try:
        sfile = sdir / f"session_{safe_sid}.json"
        sfile.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass
    return state


def reset_session_state(workspace_dir: str | Path | None = None, session_id: str = "default") -> dict[str, Any]:
    ws_root = resolve_workspace_root(workspace_dir)
    current = load_session_state(ws_root, session_id)
    cleared = {
        "session_id": current["session_id"],
        "workspace": str(ws_root),
        "taints": [],
        "taint_sources": {},
        "blast_radius": 0,
        "turn_count": 0,
        "updated_at": time.time(),
        "last_audit_hash": current.get("last_audit_hash", "GENESIS"),
    }
    save_session_state(ws_root, cleared)
    return cleared


def verify_audit_chain(workspace_dir: str | Path | None = None) -> dict[str, Any]:
    ws_root = resolve_workspace_root(workspace_dir)
    sdir = _state_storage_dir(ws_root)
    audit_file = sdir / "audit.jsonl"
    if not audit_file.is_file():
        return {"valid": True, "checked_records": 0, "audit_path": str(audit_file)}

    checked = 0
    expected_prev = None
    try:
        for line_no, raw in enumerate(audit_file.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw.strip():
                continue
            rec = json.loads(raw)
            rec_hash = rec.pop("hash", "")
            if expected_prev is not None and rec.get("prev_hash") != expected_prev:
                return {"valid": False, "checked_records": checked, "failed_line": line_no, "reason": "prev_hash chain mismatch"}
            canonical = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
            computed = "sha384:" + hashlib.sha384(canonical).hexdigest()
            if rec_hash != computed:
                return {"valid": False, "checked_records": checked, "failed_line": line_no, "reason": "record SHA-384 digest mismatch"}
            expected_prev = rec_hash
            checked += 1
    except Exception as exc:
        return {"valid": False, "checked_records": checked, "reason": str(exc)}

    return {"valid": True, "checked_records": checked, "head_hash": expected_prev or "GENESIS", "audit_path": str(audit_file)}


# ============================================================================
# 6. Policy Discovery, Schema Validation & Deterministic Evaluation
# ============================================================================


def find_policy_file(
    explicit_path: str | Path | None = None,
    workspace_dir: str | Path | None = None,
) -> Path | None:
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    env_path = os.environ.get("POLIGIN_POLICY_FILE", "").strip()
    if env_path:
        candidates.append(Path(env_path))

    ws_root = resolve_workspace_root(workspace_dir)
    # Guard: do NOT accidentally load a policy from the installed plugin cache dir unless explicitly requested
    if ws_root != PLUGIN_ROOT or workspace_dir is not None:
        candidates.append(ws_root / ".poligin" / "policy.json")
        candidates.append(ws_root / "poligin.policy.json")

    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def validate_policy_dict(doc: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["Policy document must be a JSON object."]

    strategy = str(doc.get("strategy", "first_match")).lower()
    if strategy not in ("first_match", "deny_overrides", "all_allow"):
        errors.append("strategy must be one of: first_match, deny_overrides, all_allow.")

    default_eff = str(doc.get("default_effect", "deny")).lower()
    if default_eff not in ("allow", "deny", "ask"):
        errors.append("default_effect must be one of: allow, deny, ask.")

    if "max_blast_radius" in doc:
        mbr = doc["max_blast_radius"]
        if not isinstance(mbr, int) or mbr < 1:
            errors.append("max_blast_radius must be a positive integer.")

    rules = doc.get("rules", [])
    if not isinstance(rules, list):
        errors.append("'rules' must be an array of rule objects.")
        return errors

    seen_ids: set[str] = set()
    dummy_env = {
        "action": "read_file",
        "resource": "src/app.py",
        "roles": [],
        "groups": [],
        "session_taints": [],
        "blast_radius": 0,
        "outside_workspace": False,
        "is_exfil_sink": False,
        "encoded_payload_detected": False,
    }
    for idx, rule in enumerate(rules):
        prefix = f"rules[{idx}]"
        if not isinstance(rule, dict):
            errors.append(f"{prefix} must be an object.")
            continue
        rid = str(rule.get("id", "")).strip()
        if not rid:
            errors.append(f"{prefix}.id is required.")
        elif rid in seen_ids:
            errors.append(f"{prefix}.id '{rid}' is duplicated.")
        else:
            seen_ids.add(rid)

        eff = str(rule.get("effect", "")).lower()
        if eff not in ("allow", "deny", "ask", "require_approval"):
            errors.append(f"{prefix}.effect must be allow, deny, or ask.")

        prio = rule.get("priority", 100)
        if not isinstance(prio, int):
            errors.append(f"{prefix}.priority must be an integer.")

        for list_field in ("actions", "resources", "roles", "groups", "add_taints"):
            if list_field in rule:
                val = rule[list_field]
                if not isinstance(val, list) or not val or not all(isinstance(x, str) for x in val):
                    errors.append(f"{prefix}.{list_field} must be a non-empty array of strings.")

        if "condition" in rule and rule["condition"]:
            if not isinstance(rule["condition"], str):
                errors.append(f"{prefix}.condition must be a string expression.")
            else:
                try:
                    evaluate_condition(rule["condition"], dummy_env)
                except Exception as exc:
                    errors.append(f"{prefix}.condition syntax error: {exc}")

    return errors


def _matches_principal(rule_items: list[str], caller_items: list[str]) -> bool:
    if not rule_items or "*" in rule_items:
        return True
    caller_lower = {c.lower() for c in caller_items if c}
    return any(r.lower() in caller_lower for r in rule_items)


def load_effective_policy(
    policy_path: Path | None = None,
    workspace_dir: str | Path | None = None,
) -> dict[str, Any]:
    target = policy_path or find_policy_file(workspace_dir=workspace_dir)
    if target is None:
        ordered = sorted(BASELINE_RULES, key=lambda r: int(r.get("priority", 0)), reverse=True)
        return {
            "strategy": "first_match",
            "default_effect": "allow",
            "max_blast_radius": 100,
            "blast_exceeded_effect": "ask",
            "rules": ordered,
            "source": "built-in-baseline",
        }

    raw = json.loads(target.read_text(encoding="utf-8"))
    errs = validate_policy_dict(raw)
    if errs:
        raise ValueError("; ".join(errs))

    default_eff = str(raw.get("default_effect", "allow")).lower()
    strategy = str(raw.get("strategy", "first_match")).lower()
    custom_rules = list(raw.get("rules", []))
    if raw.get("include_baseline", True):
        for b_rule in BASELINE_RULES:
            if (default_eff == "deny" or strategy == "all_allow") and b_rule["id"] == "baseline-default-workspace-allow":
                continue
            if default_eff == "deny" and b_rule["id"] == "baseline-protect-outside-workspace-writes":
                b_rule = {**b_rule, "effect": "deny"}
            custom_rules.append(b_rule)

    ordered = sorted(custom_rules, key=lambda r: int(r.get("priority", 100)), reverse=True)
    return {
        "strategy": strategy,
        "default_effect": default_eff,
        "max_blast_radius": int(raw.get("max_blast_radius", 100)),
        "blast_exceeded_effect": str(raw.get("blast_exceeded_effect", "ask")).lower(),
        "rules": ordered,
        "source": str(target),
    }


def _default_blast_cost(action: str, resource: str) -> int:
    if action == "execute_command" and resource.startswith("shell:"):
        exe = resource.split(":", 1)[1].lower()
        if exe in HIGH_IMPACT_SHELL_COSTS:
            return HIGH_IMPACT_SHELL_COSTS[exe]
    return ACTION_DEFAULT_BLAST_COST.get(action, 2)


def _decision_rank(decision: str) -> int:
    return {"deny": 3, "ask": 2, "allow": 1}.get(decision, 3)


def _evaluate_single_op(
    op: dict[str, Any],
    policy: dict[str, Any],
    caller_roles: list[str],
    caller_groups: list[str],
    session_taints: list[str],
    current_blast: int,
) -> dict[str, Any]:
    action = str(op["action"])
    resource = str(op["resource"])
    outside_ws = bool(op.get("outside_workspace", False))
    is_exfil = bool(op.get("is_exfil_sink", False))
    encoded_det = bool(op.get("encoded_payload_detected", False))

    cond_env = {
        "action": action,
        "resource": resource,
        "roles": caller_roles,
        "groups": caller_groups,
        "session_taints": list(session_taints),
        "blast_radius": current_blast,
        "outside_workspace": outside_ws,
        "is_exfil_sink": is_exfil,
        "encoded_payload_detected": encoded_det,
    }

    strategy = policy["strategy"]
    default_effect = policy["default_effect"]
    matched_rules: list[dict[str, Any]] = []
    trace: list[dict[str, Any]] = []

    for rule in policy["rules"]:
        rid = str(rule.get("id", "rule"))
        rname = str(rule.get("name", rid))
        prio = int(rule.get("priority", 100))
        r_roles = rule.get("roles", ["*"])
        r_groups = rule.get("groups", ["*"])
        r_actions = rule.get("actions", ["*"])
        r_resources = rule.get("resources", ["*"])
        r_cond = str(rule.get("condition") or "").strip()

        if not _matches_principal(r_roles, caller_roles):
            trace.append({"rule_id": rid, "priority": prio, "outcome": "skipped", "detail": "role mismatch"})
            continue
        if not _matches_principal(r_groups, caller_groups):
            trace.append({"rule_id": rid, "priority": prio, "outcome": "skipped", "detail": "group mismatch"})
            continue
        if not matches_any_pattern(r_actions, action):
            trace.append({"rule_id": rid, "priority": prio, "outcome": "skipped", "detail": f"action '{action}' did not match {r_actions}"})
            continue
        if not matches_any_pattern(r_resources, resource):
            trace.append({"rule_id": rid, "priority": prio, "outcome": "skipped", "detail": f"resource '{resource}' did not match {r_resources}"})
            continue
        if r_cond:
            try:
                if not evaluate_condition(r_cond, cond_env):
                    trace.append({"rule_id": rid, "priority": prio, "outcome": "skipped", "detail": f"condition false: {r_cond}"})
                    continue
            except Exception as exc:
                trace.append({"rule_id": rid, "priority": prio, "outcome": "error", "detail": f"condition error: {exc}"})
                continue

        raw_eff = str(rule.get("effect", "deny")).lower()
        if raw_eff == "allow":
            dec, eff = "allow", "ALLOW"
        elif raw_eff in ("ask", "require_approval", "challenge"):
            dec, eff = "ask", "REQUIRE_APPROVAL"
        else:
            dec, eff = "deny", "DENY"

        reason = str(rule.get("reason") or rname)
        cost = int(rule["blast_cost"]) if "blast_cost" in rule else _default_blast_cost(action, resource)
        add_taints = [str(t) for t in rule.get("add_taints", [])]

        match_item = {
            "decision": dec,
            "effect": eff,
            "rule_id": rid,
            "reason": reason,
            "blast_cost": cost,
            "add_taints": add_taints,
        }
        trace.append({"rule_id": rid, "priority": prio, "outcome": "matched", "effect": eff, "detail": reason})
        matched_rules.append(match_item)

        if strategy == "first_match":
            break

    if not matched_rules:
        effect_map = {"allow": ("allow", "ALLOW"), "ask": ("ask", "REQUIRE_APPROVAL"), "deny": ("deny", "DENY")}
        dec, eff = effect_map.get(default_effect, ("deny", "DENY"))
        return {
            "action": action,
            "resource": resource,
            "outside_workspace": outside_ws,
            "decision": dec,
            "effect": eff,
            "rule_id": "default-effect",
            "reason": f"No rule matched; applied default_effect={default_effect}.",
            "blast_cost": _default_blast_cost(action, resource),
            "add_taints": [],
            "trace": trace,
        }

    if strategy == "deny_overrides":
        winner = max(matched_rules, key=lambda m: _decision_rank(m["decision"]))
    elif strategy == "all_allow":
        non_allows = [m for m in matched_rules if m["decision"] != "allow"]
        winner = max(non_allows, key=lambda m: _decision_rank(m["decision"])) if non_allows else matched_rules[0]
    else:
        winner = matched_rules[0]

    # Collect taints from any matched allow rules as well
    combined_taints: list[str] = []
    for m in matched_rules:
        for t in m["add_taints"]:
            if t not in combined_taints:
                combined_taints.append(t)

    return {
        "action": action,
        "resource": resource,
        "outside_workspace": outside_ws,
        "decision": winner["decision"],
        "effect": winner["effect"],
        "rule_id": winner["rule_id"],
        "reason": winner["reason"],
        "blast_cost": winner["blast_cost"],
        "add_taints": combined_taints,
        "trace": trace,
    }


def evaluate_local(
    action: str,
    resource: str,
    roles: list[str] | None = None,
    groups: list[str] | None = None,
    policy_path: Path | None = None,
    workspace_dir: str | Path | None = None,
    command_str: str | None = None,
    session_id: str = "default",
    mutate_session: bool = True,
) -> dict[str, Any]:
    """Evaluate a tool call (including multi-part shell chains) with stateful session taints & blast budget."""
    ws_root = resolve_workspace_root(workspace_dir)
    caller_roles = roles or []
    caller_groups = groups or []
    policy = load_effective_policy(policy_path=policy_path, workspace_dir=ws_root)
    session = load_session_state(ws_root, session_id=session_id)

    # Build atomic sub-operations list
    if action == "execute_command" and command_str and command_str.strip():
        ops = extract_shell_operations(command_str, workspace_dir=ws_root)
    else:
        norm_res, out_ws = normalize_resource_path(resource, workspace_dir=ws_root, fallback=resource or f"tool/{action}")
        is_exfil = action in ("web_fetch", "network_egress") and (
            norm_res.startswith("http://") or norm_res.startswith("https://")
        )
        ops = [
            {
                "action": action,
                "resource": norm_res,
                "outside_workspace": out_ws,
                "encoded_payload_detected": False,
                "is_exfil_sink": is_exfil,
            }
        ]

    active_taints: list[str] = list(session.get("taints", []))
    taint_sources: dict[str, str] = dict(session.get("taint_sources", {}))
    running_blast = int(session.get("blast_radius", 0))
    max_blast = int(policy["max_blast_radius"])

    op_results: list[dict[str, Any]] = []
    new_taints_added: list[str] = []
    total_turn_cost = 0

    for op in ops:
        res = _evaluate_single_op(
            op=op,
            policy=policy,
            caller_roles=caller_roles,
            caller_groups=caller_groups,
            session_taints=active_taints,
            current_blast=running_blast + total_turn_cost,
        )
        # Automatic taint classification on sensitive file reads & untrusted web fetches
        if res["decision"] == "allow":
            if res["action"] == "read_file":
                if matches_any_pattern(SECRET_FILE_PATTERNS, res["resource"]) and "SECRET" not in res["add_taints"]:
                    res["add_taints"].append("SECRET")
                if matches_any_pattern(FINANCIAL_PII_PATTERNS, res["resource"]) and "FINANCIAL" not in res["add_taints"]:
                    res["add_taints"].append("FINANCIAL")
            elif res["action"] == "web_fetch" and "UNTRUSTED_INPUT" not in res["add_taints"]:
                res["add_taints"].append("UNTRUSTED_INPUT")

            for t in res["add_taints"]:
                if t not in active_taints:
                    active_taints.append(t)
                    taint_sources[t] = res["resource"]
                    new_taints_added.append(t)

        total_turn_cost += int(res["blast_cost"])
        op_results.append(res)

    # Combine across all sub-operations using strictest-wins (deny > ask > allow),
    # preferring explicit policy rule matches over generic default-effect fallbacks.
    primary = max(
        op_results,
        key=lambda r: (_decision_rank(r["decision"]), 0 if r["rule_id"] == "default-effect" else 1),
    )
    final_decision = primary["decision"]
    final_effect = primary["effect"]
    final_rule_id = primary["rule_id"]
    final_reason = primary["reason"]

    # Enrich exfiltration/taint reason with taint provenance so developer sees exact source file
    if taint_sources and final_decision != "allow" and (
        "taint" in final_rule_id.lower()
        or "exfil" in final_rule_id.lower()
        or "taint" in final_reason.lower()
    ):
        prov = ", ".join(f"{k} (from {v})" for k, v in taint_sources.items())
        final_reason = f"{final_reason} Active taints: {prov}."

    # Enforce cumulative session blast-radius ceiling on state-mutating / non-trivial turns
    projected_blast = running_blast + total_turn_cost
    if final_decision == "allow" and total_turn_cost > 1 and projected_blast > max_blast:
        exceeded_eff = policy.get("blast_exceeded_effect", "ask")
        final_decision = "deny" if exceeded_eff == "deny" else "ask"
        final_effect = "DENY" if final_decision == "deny" else "REQUIRE_APPROVAL"
        final_rule_id = "session-blast-radius-exceeded"
        final_reason = (
            f"Cumulative session blast radius ({projected_blast}/{max_blast}) exceeded ceiling; "
            "human confirmation or session reset required."
        )

    if mutate_session:
        session["turn_count"] = int(session.get("turn_count", 0)) + 1
        if final_decision == "allow":
            session["taints"] = active_taints
            session["taint_sources"] = taint_sources
            session["blast_radius"] = projected_blast
        save_session_state(
            ws_root,
            session,
            audit_entry={
                "action": primary["action"],
                "resource": primary["resource"],
                "decision": final_decision,
                "rule_id": final_rule_id,
                "blast_radius": session["blast_radius"],
                "taints": session["taints"],
            },
        )

    all_traces: list[dict[str, Any]] = []
    for r in op_results:
        for t_entry in r["trace"]:
            all_traces.append({"op": f"{r['action']}:{r['resource']}", **t_entry})

    return {
        "allowed": final_decision == "allow",
        "decision": final_decision,
        "effect": final_effect,
        "rule_id": final_rule_id,
        "reason": final_reason,
        "normalized_action": primary["action"],
        "normalized_resource": primary["resource"],
        "outside_workspace": primary["outside_workspace"],
        "evaluated_operations": [
            {"action": r["action"], "resource": r["resource"], "decision": r["decision"], "rule_id": r["rule_id"]}
            for r in op_results
        ],
        "session": {
            "session_id": session["session_id"],
            "active_taints": active_taints if final_decision == "allow" else session.get("taints", []),
            "taint_sources": taint_sources if final_decision == "allow" else session.get("taint_sources", {}),
            "new_taints_added": new_taints_added if final_decision == "allow" else [],
            "blast_radius": projected_blast if final_decision == "allow" else running_blast,
            "max_blast_radius": max_blast,
        },
        "policy_source": policy["source"],
        "strategy": policy["strategy"],
        "trace": all_traces,
    }
