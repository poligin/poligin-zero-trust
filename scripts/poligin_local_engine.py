#!/usr/bin/env python3
"""Standalone Local Zero-Trust Policy Engine for Poligin GitHub Copilot Plugin.

Provides deterministic offline RBAC/ABAC & path/command guardrail evaluation
when no remote Enterprise Poligin Gateway (POLIGIN_GATEWAY_URL) is configured.

Website: https://www.poligin.com
Repository: https://github.com/poligin/poligin-zero-trust
License: Apache-2.0
"""

from __future__ import annotations

import fnmatch
import json
import os
from pathlib import Path
from typing import Any

BASELINE_RULES: list[dict[str, Any]] = [
    {
        "id": "baseline-protect-secrets-write",
        "name": "Require confirmation before modifying secrets or keys",
        "priority": 200,
        "effect": "ask",
        "roles": ["*"],
        "groups": ["*"],
        "actions": ["write_file", "delete_file", "delete_*"],
        "resources": [
            ".env",
            ".env.*",
            "*/.env",
            "*/.env.*",
            "*id_rsa*",
            "*id_ed25519*",
            "*.pem",
            "*.key",
            "*.p12",
            "*.pfx",
            "*credentials*",
            ".ssh/*",
            "*/.ssh/*",
        ],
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
        "resources": [
            ".github/workflows/*",
            "*/.github/workflows/*",
            ".gitlab-ci.yml",
        ],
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
            "shell:dd",
            "shell:mkfs*",
            "shell:terraform",
            "shell:kubectl",
            "shell:helm",
            "shell:aws",
            "shell:az",
            "shell:gcloud",
        ],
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
        "reason": "Allowed by Poligin local developer baseline policy.",
    },
]

PRESET_POLICIES: dict[str, dict[str, Any]] = {
    "standard": {
        "version": "1.0",
        "strategy": "first_match",
        "default_effect": "allow",
        "include_baseline": True,
        "rules": [
            {
                "id": "block-prod-config-writes",
                "name": "Block direct agent edits to production config",
                "priority": 250,
                "effect": "deny",
                "roles": ["*"],
                "groups": ["*"],
                "actions": ["write_file", "delete_file"],
                "resources": ["config/production/*", "deploy/prod/*"],
                "reason": "Direct agent edits to production configuration are prohibited.",
            }
        ],
    },
    "strict": {
        "version": "1.0",
        "strategy": "first_match",
        "default_effect": "deny",
        "include_baseline": True,
        "rules": [
            {
                "id": "allow-src-and-test-edits",
                "name": "Allow reads everywhere and writes only in src/ and tests/",
                "priority": 120,
                "effect": "allow",
                "roles": ["*"],
                "groups": ["*"],
                "actions": ["write_file"],
                "resources": ["src/*", "tests/*", "test/*"],
                "reason": "Writes permitted inside src/ and tests/ directories.",
            },
            {
                "id": "allow-workspace-reads",
                "name": "Allow read-only inspection",
                "priority": 110,
                "effect": "allow",
                "roles": ["*"],
                "groups": ["*"],
                "actions": ["read_file", "list_directory", "search_files"],
                "resources": ["*"],
                "reason": "Read-only inspection permitted.",
            },
        ],
    },
    "finance-readonly": {
        "version": "1.0",
        "strategy": "first_match",
        "default_effect": "allow",
        "include_baseline": True,
        "rules": [
            {
                "id": "deny-finance-mutations",
                "name": "Deny writes and shell execution on financial records for okta-finance",
                "priority": 260,
                "effect": "deny",
                "roles": ["*"],
                "groups": ["okta-finance", "*"],
                "actions": ["write_file", "delete_file", "execute_command"],
                "resources": ["financial/*", "*/financial/*", "*payroll*"],
                "reason": "Financial and payroll artifacts are read-only under Zero-Trust policy.",
            }
        ],
    },
}


def find_policy_file(explicit_path: str | None = None) -> Path | None:
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    env_path = os.environ.get("POLIGIN_POLICY_FILE", "").strip()
    if env_path:
        candidates.append(Path(env_path))
    cwd = Path.cwd()
    candidates.append(cwd / ".poligin" / "policy.json")
    candidates.append(cwd / "poligin.policy.json")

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

    default_eff = str(doc.get("default_effect", "deny")).lower()
    if default_eff not in ("allow", "deny", "ask"):
        errors.append("default_effect must be one of: allow, deny, ask.")

    rules = doc.get("rules", [])
    if not isinstance(rules, list):
        errors.append("'rules' must be an array of rule objects.")
        return errors

    seen_ids: set[str] = set()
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

        for list_field in ("actions", "resources", "roles", "groups"):
            if list_field in rule:
                val = rule[list_field]
                if not isinstance(val, list) or not val or not all(isinstance(x, str) for x in val):
                    errors.append(f"{prefix}.{list_field} must be a non-empty array of strings.")

    return errors


def _matches_any(patterns: list[str], value: str) -> bool:
    if not patterns or "*" in patterns:
        return True
    val_norm = value.lstrip("./")
    for pat in patterns:
        pat_norm = pat.lstrip("./")
        if fnmatch.fnmatchcase(val_norm, pat_norm) or fnmatch.fnmatchcase(value, pat):
            return True
    return False


def _matches_principal(rule_items: list[str], caller_items: list[str]) -> bool:
    if not rule_items or "*" in rule_items:
        return True
    caller_lower = {c.lower() for c in caller_items if c}
    return any(r.lower() in caller_lower for r in rule_items)


def load_effective_policy(policy_path: Path | None = None) -> tuple[str, list[dict[str, Any]], str]:
    target = policy_path or find_policy_file()
    if target is None:
        rules = sorted(BASELINE_RULES, key=lambda r: int(r.get("priority", 0)), reverse=True)
        return "allow", rules, "built-in-baseline"

    raw = json.loads(target.read_text(encoding="utf-8"))
    errs = validate_policy_dict(raw)
    if errs:
        raise ValueError("; ".join(errs))

    custom_rules = list(raw.get("rules", []))
    if raw.get("include_baseline", True):
        # Exclude baseline catch-all allow if default_effect is deny
        default_eff = str(raw.get("default_effect", "allow")).lower()
        for b_rule in BASELINE_RULES:
            if default_eff == "deny" and b_rule["id"] == "baseline-default-workspace-allow":
                continue
            custom_rules.append(b_rule)

    ordered = sorted(custom_rules, key=lambda r: int(r.get("priority", 100)), reverse=True)
    return str(raw.get("default_effect", "allow")).lower(), ordered, str(target)


def evaluate_local(
    action: str,
    resource: str,
    roles: list[str] | None = None,
    groups: list[str] | None = None,
    policy_path: Path | None = None,
) -> dict[str, Any]:
    caller_roles = roles or []
    caller_groups = groups or []
    default_effect, rules, source = load_effective_policy(policy_path)

    trace: list[dict[str, Any]] = []
    for rule in rules:
        rid = str(rule.get("id", "rule"))
        rname = str(rule.get("name", rid))
        prio = int(rule.get("priority", 100))
        r_roles = rule.get("roles", ["*"])
        r_groups = rule.get("groups", ["*"])
        r_actions = rule.get("actions", ["*"])
        r_resources = rule.get("resources", ["*"])

        if not _matches_principal(r_roles, caller_roles):
            trace.append({"rule_id": rid, "priority": prio, "outcome": "skipped", "detail": "role mismatch"})
            continue
        if not _matches_principal(r_groups, caller_groups):
            trace.append({"rule_id": rid, "priority": prio, "outcome": "skipped", "detail": "group mismatch"})
            continue
        if not _matches_any(r_actions, action):
            trace.append({"rule_id": rid, "priority": prio, "outcome": "skipped", "detail": f"action '{action}' did not match {r_actions}"})
            continue
        if not _matches_any(r_resources, resource):
            trace.append({"rule_id": rid, "priority": prio, "outcome": "skipped", "detail": f"resource '{resource}' did not match {r_resources}"})
            continue

        raw_eff = str(rule.get("effect", "deny")).lower()
        if raw_eff == "allow":
            decision = "allow"
            effect = "ALLOW"
        elif raw_eff in ("ask", "require_approval", "challenge"):
            decision = "ask"
            effect = "REQUIRE_APPROVAL"
        else:
            decision = "deny"
            effect = "DENY"

        reason = str(rule.get("reason") or rname)
        trace.append({"rule_id": rid, "priority": prio, "outcome": "matched", "effect": effect, "detail": reason})
        return {
            "allowed": decision == "allow",
            "decision": decision,
            "effect": effect,
            "rule_id": rid,
            "reason": reason,
            "policy_source": source,
            "trace": trace,
        }

    effect_map = {"allow": ("allow", "ALLOW"), "ask": ("ask", "REQUIRE_APPROVAL"), "deny": ("deny", "DENY")}
    decision, effect = effect_map.get(default_effect, ("deny", "DENY"))
    return {
        "allowed": decision == "allow",
        "decision": decision,
        "effect": effect,
        "rule_id": "default-effect",
        "reason": f"No rule matched; applied default_effect={default_effect}.",
        "policy_source": source,
        "trace": trace,
    }
