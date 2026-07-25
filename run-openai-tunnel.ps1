param(
    [Parameter(Mandatory = $true)]
    [string]$ControlPlaneApiKey,

    [string]$Profile = "abit-laptop"
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$TunnelClient = Join-Path $RepoRoot "tools\tunnel-client\tunnel-client.exe"

if (-not (Test-Path $TunnelClient)) {
    throw "tunnel-client.exe not found at $TunnelClient"
}

$env:CONTROL_PLANE_API_KEY = $ControlPlaneApiKey
$env:MCP_WORKSPACE_ROOT = [string]$RepoRoot

& $TunnelClient run --profile $Profile
