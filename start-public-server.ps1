param(
    [Parameter(Mandatory = $true)]
    [string]$Token,

    [int]$Port = 3876,

    [switch]$AllowSensitive,

    [switch]$AllowReadonlyPowershell,

    [switch]$AllowWrite,

    [switch]$AllowShell
)

$ErrorActionPreference = "Stop"

$Root = Resolve-Path (Join-Path $PSScriptRoot "..")
$env:MCP_WORKSPACE_ROOT = [string]$Root
$env:MCP_TRANSPORT = "http"
$env:MCP_PUBLIC_MODE = "1"
$env:MCP_PUBLIC_TOKEN = $Token
$env:MCP_PUBLIC_ALLOW_SENSITIVE = if ($AllowSensitive) { "1" } else { "0" }
$env:MCP_PUBLIC_ALLOW_READONLY_COMMANDS = if ($AllowReadonlyPowershell -or $AllowShell) { "1" } else { "0" }
$env:MCP_PUBLIC_ALLOW_WRITE = if ($AllowWrite) { "1" } else { "0" }
$env:MCP_PUBLIC_ALLOW_SHELL = if ($AllowShell) { "1" } else { "0" }
$env:MCP_HTTP_PORT = [string]$Port
$env:MCP_HTTP_HOST = "127.0.0.1"

Set-Location $PSScriptRoot
$node = 'C:\Program Files\nodejs\node.exe'
if (-not (Test-Path -LiteralPath $node)) {
    $node = (Get-Command node -ErrorAction Stop).Source
}
& $node .\src\server.js --http --public
