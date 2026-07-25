# Development Server Dev-02 MCP Server

[![MCP](https://img.shields.io/badge/Protocol-MCP-111111?style=for-the-badge)](https://modelcontextprotocol.io/)
[![Node.js](https://img.shields.io/badge/Node.js-22+-3C873A?style=for-the-badge&logo=node.js&logoColor=white)](https://nodejs.org/)
[![Public Repo](https://img.shields.io/badge/Status-Public-0A66C2?style=for-the-badge)](https://github.com/ABiT-Consulting/mcp_server_Development_Dev02)

An MCP server for AI agents that need controlled access to a real Windows development workspace.

This project powers a Dev-02 workspace so tools like ChatGPT, Codex, and other MCP-compatible AI agents can inspect files, search code, run approved PowerShell workflows, and help with engineering tasks over a secure HTTP or stdio transport.

## Why this project exists

Most AI agents are useful for text, but limited when they cannot safely interact with a real development environment.

This server bridges that gap by exposing practical workspace tools through MCP:

- workspace discovery
- code and text search
- file reads
- controlled PowerShell execution
- background PowerShell jobs
- health and diagnostics endpoints

That makes it useful for:

- AI-assisted debugging
- deployment support
- live workspace triage
- developer-agent automation
- remote engineering assistance

## What makes it useful for AI agents

```mermaid
flowchart LR
    A[AI Agent] --> B[MCP Server]
    B --> C[Workspace Files]
    B --> D[PowerShell Tasks]
    B --> E[Diagnostics]
    B --> F[Public HTTP MCP Endpoint]
```

- Gives AI agents access to the actual development workspace instead of mock examples.
- Supports MCP over HTTP for hosted agent workflows.
- Supports local stdio mode for direct machine-side development use.
- Includes public-mode controls for safer external exposure.
- Can be paired with a tunnel so ChatGPT can securely connect to the server.

## Core capabilities

- `workspace_info`
- `server_inventory`
- `list_directory`
- `read_text_file`
- `search_workspace`
- `erpnext_task_count`
- `create_directory`
- `write_text_file`
- `dev_agent_health_check`
- `dev_agent_poll_once`
- `run_server_powershell`
- `run_powershell`
- `start_powershell_background`
- `read_powershell_background`
- `wait_powershell_background`

## Architecture

```mermaid
sequenceDiagram
    participant U as User
    participant A as AI Agent
    participant M as MCP Server
    participant W as Dev-02 Workspace

    U->>A: Ask for engineering help
    A->>M: Call MCP tool
    M->>W: Read files / run task
    W-->>M: Return result
    M-->>A: MCP response
    A-->>U: Actionable answer
```

## Security and public publishing note

This public repository is intended to share the MCP server code only.

It does not include:

- runtime secrets
- tunnel API keys
- private tokens
- `.env` files
- local logs
- machine-specific secret material

If you deploy this project yourself, keep all secrets outside the repository and inject them at runtime.

## Run locally over stdio

```powershell
cd C:\Code\mcp_server_Development_Dev02
npm install
npm start
```

## Run as public HTTP MCP server

Use public mode when you want an MCP-compatible client such as ChatGPT to connect through a secure tunnel or HTTPS endpoint.

```powershell
cd C:\Code\mcp_server_Development_Dev02
.\start-public-server.ps1 -Token "<random-token>"
```

### Public mode options

- Default public mode aims to be safer for external access.
- Sensitive access should only be enabled intentionally.
- Shell and write features should only be enabled when you trust the connected agent and understand the environment impact.

Examples:

```powershell
.\start-public-server.ps1 -Token "<random-token>" -AllowSensitive -AllowReadonlyPowershell
```

```powershell
.\start-public-server.ps1 -Token "<random-token>" -AllowSensitive -AllowWrite -AllowShell
```

When shell access is enabled, the preferred tool is `run_server_powershell`.

## Use with ChatGPT or other hosted AI agents

The MCP endpoint follows this shape:

```text
https://<your-host>/mcp?token=<random-token>
```

Typical hosted workflow:

1. Start the MCP server in HTTP public mode.
2. Expose it through a secure tunnel or trusted HTTPS route.
3. Register the MCP URL in your AI client or agent platform.
4. Connect an agent and start using the workspace tools.

## OpenAI tunnel workflow

If you are using an OpenAI-compatible tunnel setup, the repository includes helper scripts for initializing and running that tunnel flow.

Initialize the profile:

```powershell
cd C:\Code\mcp_server_Development_Dev02
.\init-openai-tunnel.ps1 `
  -TunnelId "tunnel_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" `
  -ControlPlaneApiKey "sk-..."
```

Run the tunnel:

```powershell
cd C:\Code\mcp_server_Development_Dev02
.\run-openai-tunnel.ps1 -ControlPlaneApiKey "sk-..."
```

## Validation

Run the included smoke tests:

```powershell
cd C:\Code\mcp_server_Development_Dev02
npm run check
npm run check:http
```

## Who this is for

- teams building AI developer agents
- companies exposing internal workspaces to MCP-compatible assistants
- engineers experimenting with live AI operations on Windows dev servers
- anyone building practical agent workflows beyond simple chat

## Credits

Built and maintained by the ABiT Consulting engineering workflow for AI-assisted development operations on real project infrastructure.

If you use this project, feel free to keep visible credit to the ABiT Consulting implementation approach when sharing forks or derivatives.
