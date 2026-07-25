$ErrorActionPreference = 'Stop'
$serverDir = 'C:\Code\mcp-dev02-server'
$startupLog = Join-Path $serverDir 'server-startup.log'

try {
    Set-Content -LiteralPath $startupLog -Value ('{0:u} Starting as {1}' -f (Get-Date), [Security.Principal.WindowsIdentity]::GetCurrent().Name) -Encoding UTF8
    $token = (Get-Content -LiteralPath (Join-Path $serverDir '.runtime\public-token.txt') -Raw).Trim()
    Add-Content -LiteralPath $startupLog -Value ('{0:u} Token loaded.' -f (Get-Date)) -Encoding UTF8
    $env:MCP_SERVER_NAME = 'Development Server Dev-02'
    $env:MCP_SERVER_VERSION = '0.3.0-full-access'
    $env:MCP_WORKSPACE_ROOT = 'C:\Code'
    $env:MCP_ALLOWED_TOOLS = 'workspace_info,list_directory,read_text_file,search_workspace,erpnext_task_count,create_directory,write_text_file,dev_agent_health_check,dev_agent_poll_once,run_readonly_powershell,run_server_powershell,run_powershell,start_powershell_background,read_powershell_background'
    Set-Location $serverDir
    Add-Content -LiteralPath $startupLog -Value ('{0:u} Launching public server.' -f (Get-Date)) -Encoding UTF8
    & (Join-Path $serverDir 'start-public-server.ps1') -Token $token -Port 3882 -AllowSensitive -AllowWrite -AllowShell
} catch {
    Add-Content -LiteralPath $startupLog -Value ('{0:u} ERROR: {1}' -f (Get-Date), $_.Exception.Message) -Encoding UTF8
    throw
}
