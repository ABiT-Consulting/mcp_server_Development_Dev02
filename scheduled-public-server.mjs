import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';

const startupLog = 'C:\\Windows\\Temp\\mcp-dev02-node-startup.log';
appendFileSync(startupLog, new Date().toISOString() + ' bootstrap started\n');

const serverDir = 'C:\\Code\\mcp-dev02-server';
const runtimeTokenPath = serverDir + '\\.runtime\\public-token.txt';
const extraTokensPath = serverDir + '\\.runtime\\accepted-public-tokens.txt';
const fallbackTokenPath = 'C:\\ProgramData\\ABIT\\mcp-dev02\\public-token.txt';
let token = '';
try {
  token = readFileSync(runtimeTokenPath, 'utf8').trim();
} catch {
  token = readFileSync(fallbackTokenPath, 'utf8').trim();
  try { writeFileSync(runtimeTokenPath, token, { encoding: 'utf8' }); } catch {}
}
appendFileSync(startupLog, new Date().toISOString() + ' token loaded\n');

let tokenList = token;
try {
  const extras = readFileSync(extraTokensPath, 'utf8')
    .split(/\r?\n/)
    .map((value) => value.trim())
    .filter(Boolean);
  tokenList = [token, ...extras].filter(Boolean).join(',');
} catch {}
appendFileSync(startupLog, new Date().toISOString() + ' token list prepared\n');

Object.assign(process.env, {
  MCP_SERVER_NAME: 'Development Server Dev-02',
  MCP_SERVER_VERSION: '0.4.1-reliable',
  MCP_WORKSPACE_ROOT: 'C:\\Code',
  MCP_PROJECT_ROOTS: [
    'C:\\Code',
    'C:\\Users\\Jimran\\ABIT_DEV_AGENT_REPOS\\ABiT-Consulting\\sbodesk-sap-b1-enter-Indoguna',
  ].join(';'),
  MCP_ALLOWED_TOOLS: 'workspace_info,server_inventory,list_directory,read_text_file,search_workspace,erpnext_task_count,create_directory,write_text_file,dev_agent_health_check,dev_agent_poll_once,run_server_powershell,run_powershell,start_powershell_background,read_powershell_background,wait_powershell_background',
  MCP_TRANSPORT: 'http',
  MCP_PUBLIC_MODE: '1',
  MCP_PUBLIC_TOKEN: token,
  MCP_PUBLIC_TOKENS: tokenList,
  MCP_PUBLIC_ALLOW_SENSITIVE: '1',
  MCP_PUBLIC_ALLOW_READONLY_COMMANDS: '0',
  MCP_PUBLIC_ALLOW_WRITE: '1',
  MCP_PUBLIC_ALLOW_SHELL: '1',
  MCP_SESSION_TTL_MS: process.env.MCP_SESSION_TTL_MS || '300000',
  MCP_MAX_COMMAND_MS: process.env.MCP_MAX_COMMAND_MS || '60000',
  MCP_MAX_SYNC_COMMAND_MS: process.env.MCP_MAX_SYNC_COMMAND_MS || '300000',
  MCP_HTTP_PORT: process.env.MCP_HTTP_PORT || '3882',
  MCP_HTTP_HOST: process.env.MCP_HTTP_HOST || '127.0.0.1',
});

appendFileSync(startupLog, new Date().toISOString() + ' importing server\n');
await import('./src/server.js');
