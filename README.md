# ABIT Laptop MCP Server

This is a scoped MCP server for this laptop workspace. It is intentionally not a full remote shell.

## Tools

- `workspace_info`
- `list_directory`
- `read_text_file`
- `search_workspace`
- `run_readonly_powershell`
- `run_server_powershell`

## Run locally over stdio

```powershell
cd C:\Code\odoo_abit_organization\mcp-laptop-server
$env:MCP_WORKSPACE_ROOT = "C:\Code\odoo_abit_organization"
npm start
```

## Run public-safe HTTP mode for ChatGPT Server URL

This mode is intended for a temporary HTTPS tunnel. It disables the PowerShell tool and blocks common secret-bearing paths.

```powershell
cd C:\Code\odoo_abit_organization\mcp-laptop-server
.\start-public-server.ps1 -Token "<random-token>"
```

For a deliberately broad collaboration session where ChatGPT can read sensitive workspace files such as `.env` and use the restricted read-only PowerShell tool:

```powershell
.\start-public-server.ps1 -Token "<random-token>" -AllowSensitive -AllowReadonlyPowershell
```

For deployment-capable collaboration with absolute-path file writes and unrestricted PowerShell:

```powershell
.\start-public-server.ps1 -Token "<random-token>" -AllowSensitive -AllowWrite -AllowShell
```

When `-AllowShell` is enabled, ChatGPT should prefer `run_server_powershell`. It executes the requested
PowerShell command on this laptop through the MCP server and returns only stdout/stderr to ChatGPT.

Use this MCP URL from the public tunnel:

```text
https://<tunnel-host>/mcp?token=<random-token>
```

## Test

```powershell
cd C:\Code\odoo_abit_organization\mcp-laptop-server
npm run check
```

## Connect to ChatGPT with Secure MCP Tunnel

1. Create a tunnel in OpenAI Platform tunnel settings.
2. Make sure the tunnel is associated with the ChatGPT workspace where you will create the connector.
3. Create a runtime API key with permission to use the tunnel.
4. Initialize and validate the local profile:

```powershell
cd C:\Code\odoo_abit_organization\mcp-laptop-server
.\init-openai-tunnel.ps1 `
  -TunnelId "tunnel_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" `
  -ControlPlaneApiKey "sk-..."
```

5. Run the tunnel whenever ChatGPT should reach this laptop:

```powershell
cd C:\Code\odoo_abit_organization\mcp-laptop-server
.\run-openai-tunnel.ps1 -ControlPlaneApiKey "sk-..."
```

6. In ChatGPT, open connector settings, create a custom connector, choose `Tunnel`, and select or paste the tunnel ID.
