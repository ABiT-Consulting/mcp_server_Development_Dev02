$ErrorActionPreference = 'Stop'
$serverDir = 'C:\Code\mcp-dev02-server'
$token = (Get-Content -LiteralPath (Join-Path $serverDir '.runtime\public-token.txt') -Raw).Trim()
$env:MCP_SERVER_NAME = 'abit-dev-02-workspace'
$env:MCP_SERVER_VERSION = '0.2.0'
$env:MCP_WORKSPACE_ROOT = 'C:\Code'
Set-Location $serverDir
& (Join-Path $serverDir 'start-public-server.ps1') -Token $token -Port 3882 -AllowSensitive -AllowWrite -AllowShell
