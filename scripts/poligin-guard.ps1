# Poligin Zero-Trust PreToolUse Hook for GitHub Copilot (Windows PowerShell)
# Website: https://www.poligin.com | GitHub: https://github.com/poligin/poligin-zero-trust

$ErrorActionPreference = "Stop"

function Write-HookDecision([string]$Decision, [string]$Reason) {
    $Out = [ordered]@{
        permissionDecision       = $Decision
        permissionDecisionReason = $Reason
    }
    [Console]::Out.WriteLine(($Out | ConvertTo-Json -Compress -Depth 4))
    exit 0
}

if ($env:POLIGIN_MODE -and $env:POLIGIN_MODE.Trim().ToLowerInvariant() -eq "off") {
    $null = [Console]::In.ReadToEnd()
    Write-HookDecision "allow" "Poligin hook disabled (POLIGIN_MODE=off)"
}

$RawInput = [Console]::In.ReadToEnd()
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PyScript = Join-Path $ScriptDir "poligin_guard.py"

foreach ($PyCmd in @("python3", "python")) {
    if (Get-Command $PyCmd -ErrorAction SilentlyContinue) {
        try {
            $OutText = $RawInput | & $PyCmd $PyScript 2>$null
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($OutText)) {
                [Console]::Out.WriteLine($OutText.Trim())
                exit 0
            }
        } catch {
            # Continue to next candidate (e.g. if python3 is a Windows Store stub)
        }
    }
}

# Native PowerShell fallback when Python is not installed on Windows
$Ev = $null
try {
    if (-not [string]::IsNullOrWhiteSpace($RawInput)) { $Ev = $RawInput | ConvertFrom-Json }
} catch { $Ev = $null }

$ToolName = if ($Ev -and $Ev.PSObject.Properties["toolName"] -and $Ev.toolName) { [string]$Ev.toolName } else { "unknown_tool" }
$CleanTool = ($ToolName -split "__")[-1]
if ($CleanTool -in @("poligin_check_access", "poligin_explain_denial", "poligin_validate_policy", "poligin_init_policy", "poligin_session_status", "poligin_reset_session", "poligin_verify_audit")) {
    Write-HookDecision "allow" "Poligin governance MCP tool allowed"
}

$ArgsObj = $null
$RawCmd = ""
if ($Ev -and $Ev.PSObject.Properties["toolArgs"]) {
    if ($Ev.toolArgs -is [string]) {
        try { $ArgsObj = $Ev.toolArgs | ConvertFrom-Json } catch { $RawCmd = [string]$Ev.toolArgs }
    } else {
        $ArgsObj = $Ev.toolArgs
    }
} elseif ($Ev -and $Ev.PSObject.Properties["toolInput"]) {
    if ($Ev.toolInput -is [string]) {
        try { $ArgsObj = $Ev.toolInput | ConvertFrom-Json } catch { $RawCmd = [string]$Ev.toolInput }
    } else {
        $ArgsObj = $Ev.toolInput
    }
}

$RawPath = ""
if ($ArgsObj) {
    foreach ($Key in @("path", "file", "filePath", "target_file")) {
        if ($ArgsObj.PSObject.Properties[$Key] -and $ArgsObj.$Key) {
            $RawPath = ([string]$ArgsObj.$Key) -replace "\\", "/"
            break
        }
    }
    if (-not $RawCmd -and $ArgsObj.PSObject.Properties["command"] -and $ArgsObj.command) {
        $RawCmd = [string]$ArgsObj.command
    }
}

if ($CleanTool -in @("edit", "create", "write", "write_file", "create_file", "editFiles", "replace_string_in_file", "insert_edit_into_file", "delete_file")) {
    if ($RawPath -match "(^|/)\.env($|\.)|id_rsa|id_ed25519|\.pem$|\.key$|\.pfx$|(^|/)\.github/workflows/") {
        Write-HookDecision "ask" "[Poligin Local] Modifying sensitive secret or CI workflow file requires confirmation."
    }
}

if ($RawCmd) {
    $Segments = $RawCmd -split "(&&|\|\||;|\||\r?\n)"
    foreach ($Seg in $Segments) {
        if ($Seg -match "(^|\s)(rm|del|rmdir|Remove-Item|terraform|kubectl|helm|aws|az|gcloud)(\s|$)") {
            Write-HookDecision "ask" "[Poligin Local] Destructive or cloud-mutating CLI command in chain requires confirmation."
        }
    }
}

Write-HookDecision "allow" "[Poligin Local] Allowed by local baseline policy."
