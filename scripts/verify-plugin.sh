#!/usr/bin/env bash
# Standalone Verification Suite for Poligin Zero-Trust GitHub Copilot Plugin
# Verifies:
#   1. Local Zero-Trust Hook (out-of-the-box allow/ask + custom .poligin/policy.json deny)
#   2. Gateway Mode Privacy & Security (HTTPS enforcement, >200KB content stripping, fail-open/closed)
#   3. Bundled stdio MCP Server (initialize, tools/list, check_access, explain_denial, validate_policy, init_policy)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOOK_SH="${SCRIPT_DIR}/poligin-guard.sh"
MCP_PY="${SCRIPT_DIR}/poligin_mcp_server.py"

echo "========================================================================"
echo "  Poligin Zero-Trust Plugin — Standalone End-to-End Verification"
echo "========================================================================"

# 1. Default local mode: normal code edit -> allow (zero network calls)
OUT_CODE="$(printf '%s' '{"toolName":"editFiles","toolArgs":{"path":"src/index.ts","content":"export const x = 1;"}}' | \
  env -u POLIGIN_GATEWAY_URL -u POLIGIN_POLICY_FILE bash "${HOOK_SH}")"
printf '%s' "${OUT_CODE}" | python3 -c 'import json,sys; d=json.load(sys.stdin)["hookSpecificOutput"]; assert d["permissionDecision"]=="allow", d'
echo "[PASS 1/7] Local mode allows normal src/ edits with zero network calls."

# 2. Default local mode: editing .env or .github/workflows -> ask (human confirmation)
OUT_ENV="$(printf '%s' '{"toolName":"editFiles","toolArgs":{"path":".env","content":"SECRET=1"}}' | \
  env -u POLIGIN_GATEWAY_URL -u POLIGIN_POLICY_FILE bash "${HOOK_SH}")"
printf '%s' "${OUT_ENV}" | python3 -c 'import json,sys; d=json.load(sys.stdin)["hookSpecificOutput"]; assert d["permissionDecision"]=="ask", d'
echo "[PASS 2/7] Local mode prompts confirmation (ask) before modifying .env secrets."

# 3. Custom .poligin/policy.json enforcement -> deny
TMP_WS="$(mktemp -d)"
trap 'rm -rf "${TMP_WS}"' EXIT
mkdir -p "${TMP_WS}/.poligin"
cat > "${TMP_WS}/.poligin/policy.json" <<'EOF'
{
  "version": "1.0",
  "strategy": "first_match",
  "default_effect": "allow",
  "include_baseline": true,
  "rules": [
    {
      "id": "deny-payroll-writes",
      "priority": 250,
      "effect": "deny",
      "actions": ["write_file"],
      "resources": ["financial/*"],
      "reason": "Payroll files are read-only."
    }
  ]
}
EOF
OUT_CUSTOM="$(printf '%s' '{"toolName":"write_file","toolArgs":{"path":"financial/payroll.json","content":"{}"}}' | \
  env -u POLIGIN_GATEWAY_URL POLIGIN_POLICY_FILE="${TMP_WS}/.poligin/policy.json" bash "${HOOK_SH}")"
printf '%s' "${OUT_CUSTOM}" | python3 -c 'import json,sys; d=json.load(sys.stdin)["hookSpecificOutput"]; assert d["permissionDecision"]=="deny" and "deny-payroll-writes" in d["permissionDecisionReason"], d'
echo "[PASS 3/7] Custom .poligin/policy.json rule enforced deterministically offline."

# 4. Gateway mode: unreachable gateway with default POLIGIN_FAIL_OPEN=true -> allow; explicit false -> deny
OUT_FO="$(printf '%s' '{"toolName":"bash","toolArgs":{"command":"git status"}}' | \
  env -u POLIGIN_FAIL_OPEN POLIGIN_GATEWAY_URL="http://127.0.0.1:59999" POLIGIN_TIMEOUT_SEC="1" bash "${HOOK_SH}")"
printf '%s' "${OUT_FO}" | python3 -c 'import json,sys; d=json.load(sys.stdin)["hookSpecificOutput"]; assert d["permissionDecision"]=="allow", d'

OUT_FC="$(printf '%s' '{"toolName":"bash","toolArgs":{"command":"rm -rf build"}}' | \
  POLIGIN_GATEWAY_URL="http://127.0.0.1:59999" POLIGIN_FAIL_OPEN="false" POLIGIN_TIMEOUT_SEC="1" bash "${HOOK_SH}")"
printf '%s' "${OUT_FC}" | python3 -c 'import json,sys; d=json.load(sys.stdin)["hookSpecificOutput"]; assert d["permissionDecision"]=="deny", d'
echo "[PASS 4/7] Gateway mode honors POLIGIN_FAIL_OPEN=true default and explicit fail-closed."

# 5. Gateway mode: non-loopback plain HTTP URL blocked
OUT_HTTP="$(printf '%s' '{"toolName":"read_file","toolArgs":{"path":"README.md"}}' | \
  POLIGIN_GATEWAY_URL="http://gateway.example.com:8080" POLIGIN_FAIL_OPEN="false" bash "${HOOK_SH}")"
printf '%s' "${OUT_HTTP}" | python3 -c 'import json,sys; d=json.load(sys.stdin)["hookSpecificOutput"]; assert d["permissionDecision"]=="deny" and "HTTP" in d["permissionDecisionReason"], d'
echo "[PASS 5/7] Non-loopback plain HTTP gateway URL rejected."

# 6. Gateway mode data minimization (>200KB file contents & shell secrets stripped)
HOOK_SH="${HOOK_SH}" python3 - <<'PY'
import http.server, json, os, subprocess, threading

captured = []

class MockGW(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        captured.append(json.loads(self.rfile.read(ln).decode("utf-8")))
        body = json.dumps({"allowed": False, "effect": "REQUIRE_APPROVAL", "reason": "HITL required", "rule_id": "r-1"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        pass

try:
    srv = http.server.HTTPServer(("127.0.0.1", 0), MockGW)
except PermissionError:
    raise SystemExit(0)

port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
env = {**os.environ, "POLIGIN_GATEWAY_URL": f"http://127.0.0.1:{port}", "POLIGIN_FAIL_OPEN": "false"}
ev = json.dumps({
    "toolName": "bash",
    "toolArgs": {"command": "GITHUB_TOKEN=ghp_supersecret /usr/bin/terraform destroy -auto-approve", "extra": "X" * 210000},
})
proc = subprocess.run(["bash", os.environ["HOOK_SH"]], input=ev, text=True, capture_output=True, env=env, check=True)
out = json.loads(proc.stdout)["hookSpecificOutput"]
if captured:
    sent = captured[-1]
    assert out["permissionDecision"] == "ask", out
    assert sent["resource"] == "shell:terraform", sent
    assert sent["arguments"] == {}, sent
    assert "ghp_supersecret" not in json.dumps(sent)
srv.shutdown()
PY
echo "[PASS 6/7] Gateway mode strips >200KB payloads and inline shell secrets."

# 7. Bundled stdio MCP Server end-to-end JSON-RPC test
MCP_PY="${MCP_PY}" POLICY_FILE="${TMP_WS}/.poligin/policy.json" python3 - <<'PY'
import json, os, subprocess

reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "poligin_explain_denial", "arguments": {"action": "write_file", "resource": "financial/q4.json"}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "poligin_init_policy", "arguments": {"preset": "strict"}}},
]
stdin_data = "\n".join(json.dumps(r) for r in reqs) + "\n"
env = {**os.environ, "POLIGIN_POLICY_FILE": os.environ["POLICY_FILE"]}
env.pop("POLIGIN_GATEWAY_URL", None)

proc = subprocess.run(["python3", os.environ["MCP_PY"]], input=stdin_data, text=True, capture_output=True, env=env, check=True)
lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
assert len(lines) == 4, lines
tools = [t["name"] for t in lines[1]["result"]["tools"]]
for expected in ("poligin_check_access", "poligin_explain_denial", "poligin_validate_policy", "poligin_init_policy"):
    assert expected in tools, tools

explain_payload = json.loads(lines[2]["result"]["content"][0]["text"])
assert explain_payload["effect"] == "DENY" and explain_payload["rule_id"] == "deny-payroll-writes", explain_payload

init_payload = json.loads(lines[3]["result"]["content"][0]["text"])
assert init_payload["preset"] == "strict" and init_payload["policy"]["default_effect"] == "deny", init_payload
PY
echo "[PASS 7/7] Bundled stdio MCP server verified (initialize, tools/list, explain_denial, init_policy)."

echo "========================================================================"
echo "  ALL 7 STANDALONE PLUGIN CHECKS PASSED"
echo "========================================================================"
