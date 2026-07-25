@echo off
setlocal
>"C:\Windows\Temp\mcp-dev02-startup.log" echo %date% %time% wrapper started
set "MCP_SERVER_NAME=Development Server Dev-02"
set "MCP_SERVER_VERSION=0.3.0-full-access"
set "MCP_WORKSPACE_ROOT=C:\Code"
set "MCP_ALLOWED_TOOLS=workspace_info,list_directory,read_text_file,search_workspace,erpnext_task_count,create_directory,write_text_file,dev_agent_health_check,dev_agent_poll_once,run_readonly_powershell,run_server_powershell,run_powershell,start_powershell_background,read_powershell_background"
set "MCP_TRANSPORT=http"
set "MCP_PUBLIC_MODE=1"
for /f "usebackq delims=" %%T in ("C:\Code\mcp-dev02-server\.runtime\public-token.txt") do set "MCP_PUBLIC_TOKEN=%%T"
>>"C:\Windows\Temp\mcp-dev02-startup.log" echo %date% %time% token loaded
set "MCP_PUBLIC_ALLOW_SENSITIVE=1"
set "MCP_PUBLIC_ALLOW_READONLY_COMMANDS=1"
set "MCP_PUBLIC_ALLOW_WRITE=1"
set "MCP_PUBLIC_ALLOW_SHELL=1"
set "MCP_HTTP_PORT=3882"
set "MCP_HTTP_HOST=127.0.0.1"
cd /d "C:\Code\mcp-dev02-server"
>>"C:\Windows\Temp\mcp-dev02-startup.log" echo %date% %time% launching node
"C:\Program Files\nodejs\node.exe" ".\src\server.js" --http --public
