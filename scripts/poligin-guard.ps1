# Poligin Zero-Trust PreToolUse Hook for GitHub Copilot (Windows PowerShell)
# Website: https://www.poligin.com | GitHub: https://github.com/poligin/poligin-zero-trust
#
# Dual-Mode Execution:
# - Default (Standalone Local Mode): Delegates to scripts/poligin_guard.py if python3/python
#   is available, or enforces local baseline guardrails natively in PowerShell with zero network calls.
# - Enterprise Gateway Mode (when POLIGIN_GATEWAY_URL is set): Evaluates via Poligin MCP Gateway
#   with strict data minimization (POLIGIN_SEND_TOOL_ARGS=false by default).

$ErrorActionPreference = "Stop"

function Write-HookDecision([string]$Decision, [string]$Reason) {
    $Out = @{
        hookSpecificOutput = @{
            hookEventName = "PreToolUse"
            permissionDecision = $Decision
            permissionDecisionReason = $Reason
        }
    }
    [Console]::Out.WriteLine(($Out | ConvertTo-Json -Compress -Depth 5))
    exit 0
}

if ($env:POLIGIN_MODE -and $env:POLIGIN_MODE.Trim().ToLowerInvariant() -eq "off") {
    $null = [Console]::In.ReadToEnd()
    Write-HookDecision "allow" "Poligin hook disabled (POLIGIN_MODE=off)"
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PyScript = Join-Path $ScriptDir "poligin_guard.py"

foreach ($PyCmd in @("python3", "python")) {
    if (Get-Command $PyCmd -ErrorAction SilentlyContinue) {
        $RawIn = [Console]::In.ReadToEnd()
        $OutText = $RawIn | & $PyCmd $PyScript
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($OutText)) {
            [Console]::Out.WriteLine($OutText.Trim())
            exit 0
        }
        break
    }
}

# Native PowerShell fallback when Python is not installed on Windows
$RawInput = [Console]::In.ReadToEnd()
$Ev = $null
try {
    if (-not [string]::IsNullOrWhiteSpace($RawInput)) { $Ev = $RawInput | ConvertFrom-Json }
} catch { $Ev = $null }

$ToolName = if ($Ev -and $Ev.PSObject.Properties["toolName"] -and $Ev.toolName) { [string]$Ev.toolName } else { "unknown_tool" }
$CleanTool = ($ToolName -split "__")[-1]
if ($CleanTool -in @("poligin_check_access", "poligin_explain_denial", "poligin_validate_policy", "poligin_init_policy")) {
    Write-HookDecision "allow" "Poligin read-only governance tool allowed"
}

$ArgsObj = $null
if ($Ev -and $Ev.PSObject.Properties["toolArgs"]) {
    if ($Ev.toolArgs -is [string]) { try { $ArgsObj = $Ev.toolArgs | ConvertFrom-Json } catch {} }
    else { $ArgsObj = $Ev.toolArgs }
}

$RawPath = if ($ArgsObj -and $ArgsObj.PSObject.Properties["path"] -and $ArgsObj.path) { [string]$ArgsObj.path } else { "" }
if ($CleanTool -in @("edit", "create", "write", "write_file", "editFiles")) {
    if ($RawPath -match "(^|[\\/])\.env($|\.)|id_rsa|\.pem$|\.key$|\.github[\\/]workflows[\\/]") {
        Write-HookDecision "ask" "[Poligin Local] Modifying sensitive secret or CI workflow file requires confirmation."
    }
}
Write-HookDecision "allow" "[Poligin Local] Allowed by local baseline policy."
