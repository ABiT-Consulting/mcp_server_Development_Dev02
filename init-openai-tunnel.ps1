param(
    [Parameter(Mandatory = $true)]
    [string]$TunnelId,

    [Parameter(Mandatory = $true)]
    [string]$ControlPlaneApiKey,

    [string]$Profile = "abit-laptop"
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$TunnelClient = Join-Path $RepoRoot "tools\tunnel-client\tunnel-client.exe"
$Server = Join-Path $PSScriptRoot "src\server.js"

if (-not (Test-Path $TunnelClient)) {
    throw "tunnel-client.exe not found at $TunnelClient"
}

$env:CONTROL_PLANE_API_KEY = $ControlPlaneApiKey
$env:MCP_WORKSPACE_ROOT = [string]$RepoRoot

& $TunnelClient init `
    --sample sample_mcp_stdio_local `
    --profile $Profile `
    --tunnel-id $TunnelId `
    --mcp-command "node `"$Server`"" `
    --force

& $TunnelClient doctor --profile $Profile --explain

Write-Host ""
Write-Host "Profile '$Profile' is ready. Start it with:"
Write-Host "  .\run-openai-tunnel.ps1 -ControlPlaneApiKey <runtime-api-key> -Profile $Profile"
