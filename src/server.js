import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { createMcpExpressApp } from "@modelcontextprotocol/sdk/server/express.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { promises as fs } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";

const SERVER_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = path.resolve(SERVER_DIR, "..", "..");
const WORKSPACE_ROOT = path.resolve(process.env.MCP_WORKSPACE_ROOT || DEFAULT_ROOT);
const PROJECT_ROOTS = (process.env.MCP_PROJECT_ROOTS || "")
  .split(";")
  .map((projectRoot) => projectRoot.trim())
  .filter(Boolean)
  .map((projectRoot) => path.resolve(projectRoot));
const RUNTIME_DIR = path.resolve(SERVER_DIR, "..", ".runtime");
const MAX_FILE_BYTES = Number.parseInt(process.env.MCP_MAX_FILE_BYTES || "262144", 10);
const MAX_COMMAND_MS = Number.parseInt(process.env.MCP_MAX_COMMAND_MS || "15000", 10);
const MAX_SYNC_COMMAND_MS = Number.parseInt(process.env.MCP_MAX_SYNC_COMMAND_MS || "60000", 10);
const MCP_SESSION_TTL_MS = Number.parseInt(process.env.MCP_SESSION_TTL_MS || "1800000", 10);
const HTTP_PORT = Number.parseInt(process.env.MCP_HTTP_PORT || "3876", 10);
const HTTP_HOST = process.env.MCP_HTTP_HOST || "127.0.0.1";
const HTTP_MODE = process.argv.includes("--http") || process.env.MCP_TRANSPORT === "http";
const PUBLIC_MODE = process.argv.includes("--public") || process.env.MCP_PUBLIC_MODE === "1";
const PUBLIC_TOKEN = process.env.MCP_PUBLIC_TOKEN || "";
const PUBLIC_TOKENS = new Set(
  (process.env.MCP_PUBLIC_TOKENS || PUBLIC_TOKEN)
    .split(/[,\r\n]+/)
    .map((value) => value.trim())
    .filter(Boolean),
);
const SERVER_NAME = process.env.MCP_SERVER_NAME || "abit-laptop-workspace";
const SERVER_VERSION = process.env.MCP_SERVER_VERSION || "0.4.1-reliable";
const PUBLIC_ALLOW_SENSITIVE = process.env.MCP_PUBLIC_ALLOW_SENSITIVE === "1";
const PUBLIC_ALLOW_READONLY_COMMANDS = process.env.MCP_PUBLIC_ALLOW_READONLY_COMMANDS === "1";
const PUBLIC_ALLOW_WRITE = process.env.MCP_PUBLIC_ALLOW_WRITE === "1";
const PUBLIC_ALLOW_SHELL = process.env.MCP_PUBLIC_ALLOW_SHELL === "1";
const UNRESTRICTED_FILE_ACCESS = PUBLIC_ALLOW_SENSITIVE && PUBLIC_ALLOW_WRITE;
const ALLOWED_TOOLS = new Set(
  (process.env.MCP_ALLOWED_TOOLS || "")
    .split(",")
    .map((toolName) => toolName.trim())
    .filter(Boolean),
);

const POWERSHELL_CANDIDATES = [
  process.env.MCP_POWERSHELL_PATH,
  path.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
  "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  path.join(process.env.ProgramFiles || "C:\\Program Files", "PowerShell", "7", "pwsh.exe"),
  "pwsh.exe",
  "pwsh",
].filter(Boolean);
let powerShellExecutablePromise;

const INFRA_SSH_KEY = "C:\\ProgramData\\ABIT\\Keys\\abitscloud_chatgpt_ed25519";
const INFRA_TARGETS = {
  dev_host: { label: "DEV physical host", host: "15.235.9.166", user: "abit.imran" },
  kpl_himmel_host: { label: "KPL/Himmel physical host", host: "15.235.212.4", user: "abit.imran" },
  laldin_host: { label: "Laldin physical host", host: "51.222.152.230", user: "imran.abit" },
  dev_active_directory: { label: "active_directory", host: "15.235.9.166", user: "abit.imran", vm: "active_directory" },
  dev_01: { label: "DEV-01", host: "15.235.9.166", user: "abit.imran", vm: "DEV-01" },
  dev_erpnext: { label: "ERPNext-Abit-Linux", host: "15.235.9.166", user: "abit.imran", vm: "ERPNext-Abit-Linux" },
  dev_sap10server_dev: { label: "SAP10Server-dev", host: "15.235.9.166", user: "abit.imran", vm: "SAP10Server-dev" },
  dev_abitbot_off: { label: "ABTI-ABITBOT", host: "15.235.9.166", user: "abit.imran", vm: "ABTI-ABITBOT" },
  dev_sap10server_taza_off: { label: "sap10server-taza", host: "15.235.9.166", user: "abit.imran", vm: "sap10server-taza" },
  dev_tazahdb_off: { label: "TazahDb", host: "15.235.9.166", user: "abit.imran", vm: "TazahDb" },
  kpl_devserver196: { label: "ABIT-DEVDevServer196", host: "15.235.212.4", user: "abit.imran", vm: "ABIT-DEVDevServer196" },
  kpl_abitbot: { label: "ABTI-ABITBOT", host: "15.235.212.4", user: "abit.imran", vm: "ABTI-ABITBOT" },
  himmel_pc: { label: "HIMMEL-PC", host: "15.235.212.4", user: "abit.imran", vm: "HIMMEL-PC" },
  himmel_db: { label: "HIMMEL_DB via HIMMEL-PC", host: "15.235.212.4", user: "abit.imran", vm: "HIMMEL_DB" },
  kpl_03_rdc: { label: "KPL-03-RDC", host: "15.235.212.4", user: "abit.imran", vm: "KPL-03-RDC" },
  kpl_dbserver: { label: "KPL-DBSERVER via KPL-03-RDC", host: "15.235.212.4", user: "abit.imran", vm: "KPL-DBSERVER" },
  kpl_abit198_off: { label: "ABIT-198 Server", host: "15.235.212.4", user: "abit.imran", vm: "ABIT-198 Server" },
  kpl_suse_off: { label: "ABIT-230 SUSE", host: "15.235.212.4", user: "abit.imran", vm: "ABIT-230 SUSE" },
  kpl_sap215_off: { label: "ABIT-sap abit pvt ltd-215", host: "15.235.212.4", user: "abit.imran", vm: "ABIT-sap abit pvt ltd-215" },
  kpl_license_obsolete_off: { label: "KPL-01-License Server-obselete", host: "15.235.212.4", user: "abit.imran", vm: "KPL-01-License Server-obselete" },
  kpl_db_obsolete_off: { label: "KPL-02-DB Server-obselete", host: "15.235.212.4", user: "abit.imran", vm: "KPL-02-DB Server-obselete" },
  kpl_pfsense_off: { label: "pfSense-Firewall", host: "15.235.212.4", user: "abit.imran", vm: "pfSense-Firewall" },
  laldin_suse: { label: "ABIT-230 SUSE", host: "51.222.152.230", user: "imran.abit", vm: "ABIT-230 SUSE" },
  laldin_fileserver: { label: "FILESERVER", host: "51.222.152.230", user: "imran.abit", vm: "FILESERVER" },
  laldin_rdc_sap_hana: { label: "RDC-SAP-HANA", host: "51.222.152.230", user: "imran.abit", vm: "RDC-SAP-HANA" },
};

const BLOCKED_COMMAND_PATTERN =
  /\b(remove-item|rm|del|erase|rmdir|move-item|mv|copy-item|cp|set-content|add-content|new-item|out-file|invoke-webrequest|iwr|invoke-restmethod|curl|wget|start-process|stop-process|kill|shutdown|restart-computer|format-volume|diskpart|reg\s+|set-executionpolicy)\b/i;

const LONG_RUNNING_SYNC_COMMAND_PATTERN =
  /\b(npm(?:\.cmd)?\s+run\s+dev|pnpm\s+dev|yarn\s+dev|vite(?:\.cmd)?(?:\s|$)|next\s+dev|dotnet\s+(?:run|watch)|python\s+-m\s+http\.server|http-server|cloudflared\s+tunnel\s+run|start-process|start-job|while\s*\(|while\s+\(\s*\$true\s*\)|tail\s+-f)\b/i;

const INTERACTIVE_SYNC_COMMAND_PATTERN =
  /\b(git\s+(?:push|pull|fetch|clone|credential)|git-remote-https|git-credential-manager|ssh\s+-T\s+git@github\.com)\b/i;

const PUBLIC_BLOCKED_PATH_PARTS = [
  ".env",
  ".cloudflare",
  ".internal-sftp",
  ".venv",
  ".vscode",
  "node_modules",
  "whatsapp_web_profile",
  "cookie",
  "credential",
  "password",
  "secret",
  "token",
];

const PUBLIC_BLOCKED_EXTENSIONS = new Set([
  ".cer",
  ".crt",
  ".eml",
  ".key",
  ".p12",
  ".pem",
  ".pfx",
  ".rdp",
]);

const SEARCH_EXCLUDE_GLOBS = [
  "!node_modules",
  "!.git",
  "!*.eml",
  "!*.key",
  "!*.pem",
  "!*.pfx",
  "!*.p12",
  "!*.rdp",
  "!*cookie*",
  "!*credential*",
  "!*password*",
  "!*secret*",
  "!*token*",
];

const DASHBOARD_TASK_NAMES = [
  "MCP Development Server Dev-02 Server",
  "MCP Development Server Dev-02 Tunnel",
  "MCP Development Server Dev-02 Watchdog",
];

const dashboardMetrics = {
  startedAt: new Date().toISOString(),
  httpRequestCount: 0,
  mcpRequestCount: 0,
  toolCallCount: 0,
  toolErrorCount: 0,
  activeToolCalls: new Map(),
  recentActivity: [],
};

let dashboardSystemCache = {
  expiresAt: 0,
  value: null,
};

function getConfiguredTools() {
  const tools = [
    "workspace_info",
    "server_inventory",
    "list_directory",
    "read_text_file",
    "search_workspace",
    "erpnext_task_count",
  ];
  if (!PUBLIC_MODE || PUBLIC_ALLOW_READONLY_COMMANDS) {
    tools.push("run_readonly_powershell");
  }
  if (!PUBLIC_MODE || PUBLIC_ALLOW_WRITE) {
    tools.push("create_directory", "write_text_file");
  }
  if (!PUBLIC_MODE || PUBLIC_ALLOW_SHELL) {
    tools.push(
      "dev_agent_health_check",
      "dev_agent_poll_once",
      "run_server_powershell",
      "run_powershell",
      "start_powershell_background",
      "read_powershell_background",
      "wait_powershell_background",
    );
  }
  return tools.filter((toolName) => ALLOWED_TOOLS.size === 0 || ALLOWED_TOOLS.has(toolName));
}

function redactText(value) {
  return String(value || "")
    .replace(/(bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, "$1[redacted]")
    .replace(/(token|password|passwd|secret|api[_-]?key)(\s*[:=]\s*)(['"]?)[^'"\s,;]+/gi, "$1$2$3[redacted]")
    .replace(/([?&]token=)[^&\s]+/gi, "$1[redacted]");
}

function recordDashboardActivity(event) {
  dashboardMetrics.recentActivity.unshift({
    timestamp: new Date().toISOString(),
    ...event,
  });
  dashboardMetrics.recentActivity = dashboardMetrics.recentActivity.slice(0, 120);
}

function summarizeToolArguments(handlerArgs) {
  const input = handlerArgs?.[0];
  if (!input || typeof input !== "object") {
    return "";
  }
  const parts = [];
  if (input.command) {
    const preview = String(input.command).replace(/\s+/g, " ").slice(0, 220);
    parts.push(`command=${preview}${String(input.command).length > 220 ? "..." : ""}`);
  }
  if (input.cwd) {
    parts.push(`cwd=${input.cwd}`);
  }
  if (input.path) {
    parts.push(`path=${input.path}`);
  }
  if (input.id) {
    parts.push(`id=${input.id}`);
  }
  if (input.query) {
    parts.push(`query=${String(input.query).slice(0, 120)}`);
  }
  return redactText(parts.join(" | "));
}

const ENV_CANDIDATES = [
  process.env.MCP_ENV_FILE,
  path.join(WORKSPACE_ROOT, ".env"),
  path.join(WORKSPACE_ROOT, "ABIT_DEV_AGENT", ".env"),
].filter(Boolean);

function text(content) {
  return { content: [{ type: "text", text: String(content) }] };
}

function parseDotenvLine(line) {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#")) {
    return null;
  }
  const match = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
  if (!match) {
    return null;
  }
  let value = match[2].trim();
  if (
    (value.startsWith('"') && value.endsWith('"')) ||
    (value.startsWith("'") && value.endsWith("'"))
  ) {
    value = value.slice(1, -1);
  }
  return [match[1], value];
}

async function readWorkspaceEnv() {
  const env = {};
  for (const envPath of ENV_CANDIDATES) {
    try {
      const content = await fs.readFile(envPath, "utf8");
      for (const line of content.split(/\r?\n/)) {
        const parsed = parseDotenvLine(line);
        if (parsed) {
          const [key, value] = parsed;
          env[key] = value;
        }
      }
    } catch (error) {
      if (error.code !== "ENOENT") {
        throw error;
      }
    }
  }
  return env;
}

function getEnvFirst(env, names) {
  for (const name of names) {
    if (env[name]) {
      return env[name];
    }
  }
  return "";
}

async function fetchErpnextTaskCount(status) {
  const env = await readWorkspaceEnv();
  const baseUrl = getEnvFirst(env, ["ERPNEXT_URL", "FRAPPE_URL", "url"]);
  const apiKey = getEnvFirst(env, ["ERPNEXT_API_KEY", "FRAPPE_API_KEY", "api_key"]);
  const apiSecret = getEnvFirst(env, ["ERPNEXT_API_SECRET", "FRAPPE_API_SECRET", "api_secret"]);

  if (!baseUrl || !apiKey || !apiSecret) {
    throw new Error("ERPNext URL/API credentials are not configured in the local workspace environment.");
  }

  const url = new URL("/api/method/frappe.client.get_count", baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`);
  url.searchParams.set("doctype", "Task");
  url.searchParams.set("filters", JSON.stringify({ status }));

  const response = await fetch(url, {
    headers: {
      Authorization: `token ${apiKey}:${apiSecret}`,
      Accept: "application/json",
    },
  });

  const responseText = await response.text();
  let payload;
  try {
    payload = JSON.parse(responseText);
  } catch {
    payload = null;
  }

  if (!response.ok) {
    const message = payload?._server_messages || payload?.exception || payload?.message || responseText;
    throw new Error(`ERPNext count request failed with HTTP ${response.status}: ${String(message).slice(0, 500)}`);
  }

  const count = typeof payload?.message === "number" ? payload.message : Number.parseInt(payload?.message, 10);
  if (!Number.isFinite(count)) {
    throw new Error("ERPNext count response did not contain a numeric message.");
  }

  return {
    doctype: "Task",
    filters: { status },
    count,
    sourceHost: new URL(baseUrl).host,
  };
}

function resolveWorkspacePath(inputPath = ".") {
  const normalized = inputPath.trim() || ".";
  const resolved =
    UNRESTRICTED_FILE_ACCESS && path.isAbsolute(normalized)
      ? path.resolve(normalized)
      : path.resolve(WORKSPACE_ROOT, normalized);
  const relative = path.relative(WORKSPACE_ROOT, resolved);
  if (!UNRESTRICTED_FILE_ACCESS && (relative.startsWith("..") || path.isAbsolute(relative))) {
    throw new Error(`Path is outside the configured workspace root: ${inputPath}`);
  }
  return resolved;
}

function isInsideRoot(fullPath, rootPath) {
  const relative = path.relative(rootPath, fullPath);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

function assertProjectRootAllowed(fullPath, operation) {
  if (PROJECT_ROOTS.length === 0) {
    return;
  }
  if (!PROJECT_ROOTS.some((projectRoot) => isInsideRoot(fullPath, projectRoot))) {
    throw new Error(
      `${operation} is outside the configured project roots. ` +
        `Use one of: ${PROJECT_ROOTS.join("; ")}. Requested path: ${fullPath}`,
    );
  }
}

function isBlockedPublicPath(fullPath) {
  if (PUBLIC_ALLOW_SENSITIVE) {
    return false;
  }
  const relative = path.relative(WORKSPACE_ROOT, fullPath).replaceAll(path.sep, "/");
  const lower = relative.toLowerCase();
  const parts = lower.split("/");
  if (parts.some((part) => part.startsWith("."))) {
    return true;
  }
  if (PUBLIC_BLOCKED_EXTENSIONS.has(path.extname(lower))) {
    return true;
  }
  return PUBLIC_BLOCKED_PATH_PARTS.some((part) => lower.includes(part));
}

function assertPublicPathAllowed(fullPath) {
  if (PUBLIC_MODE && !PUBLIC_ALLOW_SENSITIVE && isBlockedPublicPath(fullPath)) {
    throw new Error("This path is blocked in public MCP mode.");
  }
}

async function listDirectory(relativePath, depth) {
  const root = resolveWorkspacePath(relativePath);
  assertPublicPathAllowed(root);
  const rows = [];

  async function visit(current, currentDepth) {
    const entries = await fs.readdir(current, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === "node_modules" || entry.name === ".git") {
        continue;
      }
      const fullPath = path.join(current, entry.name);
      if (PUBLIC_MODE && isBlockedPublicPath(fullPath)) {
        continue;
      }
      const relPath = path.relative(WORKSPACE_ROOT, fullPath).replaceAll(path.sep, "/");
      rows.push(`${entry.isDirectory() ? "dir " : "file"} ${relPath}`);
      if (entry.isDirectory() && currentDepth < depth) {
        await visit(fullPath, currentDepth + 1);
      }
    }
  }

  await visit(root, 0);
  return rows.slice(0, 500).join("\n") || "(empty)";
}

function resolveExecutionCwd(cwd = WORKSPACE_ROOT) {
  const trimmed = String(cwd || WORKSPACE_ROOT).trim();
  const resolved = PUBLIC_ALLOW_SHELL && path.isAbsolute(trimmed) ? path.resolve(trimmed) : resolveWorkspacePath(trimmed);
  assertProjectRootAllowed(resolved, "PowerShell cwd");
  return resolved;
}

function runCommand(command, args, options = {}) {
  return new Promise((resolve) => {
    const timeoutMs = options.timeoutMs || MAX_COMMAND_MS;
    let stdout = "";
    let stderr = "";
    let timer;
    let settled = false;

    function finish(payload) {
      if (settled) {
        return;
      }
      settled = true;
      if (timer) {
        clearTimeout(timer);
      }
      resolve(payload);
    }

    let child;
    try {
      child = spawn(command, args, {
        cwd: options.cwd || WORKSPACE_ROOT,
        env: {
          ...process.env,
          GIT_TERMINAL_PROMPT: "0",
          GCM_INTERACTIVE: "Never",
          GIT_ASKPASS: "",
          SSH_ASKPASS: "",
          GIT_SSH_COMMAND: "ssh -o BatchMode=yes",
        },
        windowsHide: true,
        shell: false,
      });
    } catch (error) {
      finish({
        code: -1,
        stdout: "",
        stderr: error.message,
        errorCode: error.code || "SPAWN_FAILED",
      });
      return;
    }

    timer = setTimeout(() => {
      stderr += `${stderr ? "\n" : ""}Command timed out after ${timeoutMs} ms.`;
      if (process.platform === "win32" && child.pid) {
        spawn("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], {
          windowsHide: true,
          stdio: "ignore",
        });
      } else {
        child.kill("SIGKILL");
      }
    }, timeoutMs);

    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
    });
    child.on("error", (error) => {
      finish({
        code: -1,
        stdout: stdout.slice(0, 20000),
        stderr: `${stderr}${stderr ? "\n" : ""}${error.message}`.slice(0, 8000),
        errorCode: error.code || "SPAWN_FAILED",
      });
    });
    child.on("close", (code) => {
      finish({
        code,
        stdout: stdout.slice(0, 20000),
        stderr: stderr.slice(0, 8000),
      });
    });
  });
}

async function resolvePowerShellExecutable() {
  if (!powerShellExecutablePromise) {
    powerShellExecutablePromise = (async () => {
      const failures = [];
      for (const executable of [...new Set(POWERSHELL_CANDIDATES)]) {
        const probe = await runCommand(
          executable,
          ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "exit 0"],
          { cwd: WORKSPACE_ROOT, timeoutMs: 5000 },
        );
        if (probe.code === 0) {
          return executable;
        }
        failures.push(`${executable}: ${probe.errorCode || probe.code}`);
      }
      throw new Error(`No usable PowerShell executable was found (${failures.join(", ")}).`);
    })().catch((error) => {
      powerShellExecutablePromise = null;
      throw error;
    });
  }
  return powerShellExecutablePromise;
}

async function runPowerShell(args, options = {}) {
  const executable = await resolvePowerShellExecutable();
  return runCommand(executable, args, options);
}

function encodedPowerShell(script) {
  return Buffer.from(script, "utf16le").toString("base64");
}

function base64Utf8(value) {
  return Buffer.from(String(value || ""), "utf8").toString("base64");
}

async function readTail(filePath, maxBytes) {
  try {
    const handle = await fs.open(filePath, "r");
    try {
      const stat = await handle.stat();
      const probeLength = Math.min(stat.size, 200);
      const probe = Buffer.alloc(probeLength);
      if (probeLength > 0) {
        await handle.read(probe, 0, probeLength, 0);
      }
      const looksUtf16Le =
        (probeLength >= 2 && probe[0] === 0xff && probe[1] === 0xfe) ||
        Array.from(probe.subarray(0, probeLength)).filter((byte, index) => index % 2 === 1 && byte === 0).length >
          probeLength / 4;
      let length = Math.max(0, Math.min(stat.size, maxBytes));
      let start = Math.max(0, stat.size - length);
      if (looksUtf16Le) {
        if (start % 2 !== 0) {
          start -= 1;
        }
        length = stat.size - start;
        if (length % 2 !== 0) {
          length -= 1;
        }
      }
      const buffer = Buffer.alloc(length);
      await handle.read(buffer, 0, length, start);
      return buffer.toString(looksUtf16Le ? "utf16le" : "utf8").replace(/^\uFEFF/, "");
    } finally {
      await handle.close();
    }
  } catch (error) {
    if (error.code === "ENOENT") {
      return "";
    }
    throw error;
  }
}

async function processIsRunning(pid) {
  if (!pid) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function getSearchBase(glob) {
  if (!glob) {
    return ".";
  }
  const normalized = glob.replaceAll("\\", "/");
  const wildcardIndex = normalized.search(/[*?\[]/);
  if (wildcardIndex <= 0) {
    return path.dirname(normalized);
  }
  const prefix = normalized.slice(0, wildcardIndex);
  const slashIndex = prefix.lastIndexOf("/");
  if (slashIndex < 0) {
    return ".";
  }
  return prefix.slice(0, slashIndex) || ".";
}

async function fallbackSearchWorkspace(query, glob) {
  const base = getSearchBase(glob);
  const root = resolveWorkspacePath(base);
  assertPublicPathAllowed(root);
  const script = `
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$pattern = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${base64Utf8(query)}'))
$glob = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${base64Utf8(glob || "")}'))
$root = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${base64Utf8(root)}'))
$workspace = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${base64Utf8(WORKSPACE_ROOT)}'))
$limit = 200
$script:matches = 0
Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue |
  Where-Object { $_.FullName -notmatch '\\\\(node_modules|\\.git)\\\\' } |
  ForEach-Object {
    $relative = $_.FullName.Substring($workspace.Length).TrimStart('\\') -replace '\\\\','/'
    if (-not $glob -or $relative -like $glob) {
      Select-String -LiteralPath $_.FullName -SimpleMatch -Pattern $pattern -ErrorAction SilentlyContinue |
        ForEach-Object {
          if ($script:matches -lt $limit) {
            $line = $_.Line
            if ($line.Length -gt 500) { $line = $line.Substring(0, 500) }
            '{0}:{1}:{2}' -f $relative, $_.LineNumber, $line
            $script:matches++
          }
        }
    }
  }
if ($script:matches -eq 0) {
  '(no matches; PowerShell fallback used because rg is not installed)'
}
`;
  const result = await runPowerShell(
        ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodedPowerShell(script)],
    { cwd: WORKSPACE_ROOT, timeoutMs: MAX_COMMAND_MS },
  );
  return result.stdout || result.stderr || `(PowerShell fallback exited ${result.code} with no output)`;
}

async function searchWorkspace(query, glob) {
  const args = ["--line-number"];
  if (PUBLIC_ALLOW_SENSITIVE) {
    args.push("--glob", "!node_modules", "--glob", "!.git", "--hidden");
  } else {
    for (const excludeGlob of SEARCH_EXCLUDE_GLOBS) {
      args.push("--glob", excludeGlob);
    }
    if (!PUBLIC_MODE) {
      args.push("--hidden");
    }
  }
  if (glob) {
    args.push("--glob", glob);
  }
  args.push(query, ".");
  const result = await runCommand("rg", args);
  if (result.errorCode === "ENOENT") {
    return fallbackSearchWorkspace(query, glob);
  }
  return result.stdout || result.stderr || `(rg exited ${result.code} with no output)`;
}

async function startBackgroundPowershell(command, cwd = WORKSPACE_ROOT) {
  await fs.mkdir(RUNTIME_DIR, { recursive: true });
  const id = `${new Date().toISOString().replace(/[:.]/g, "-")}-${randomUUID().slice(0, 8)}`;
  const outLog = path.join(RUNTIME_DIR, `background-${id}.out.log`);
  const errLog = path.join(RUNTIME_DIR, `background-${id}.err.log`);
  const statusFile = path.join(RUNTIME_DIR, `background-${id}.status.json`);
  const metadataFile = path.join(RUNTIME_DIR, `background-${id}.json`);
  const scriptFile = path.join(RUNTIME_DIR, `background-${id}.ps1`);
  const resolvedCwd = resolveExecutionCwd(cwd);
  const wrapper = `
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$env:GIT_TERMINAL_PROMPT = '0'
$env:GCM_INTERACTIVE = 'Never'
$env:GIT_ASKPASS = ''
$env:SSH_ASKPASS = ''
$env:GIT_SSH_COMMAND = 'ssh -o BatchMode=yes'
$statusFile = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${base64Utf8(statusFile)}'))
$outLog = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${base64Utf8(outLog)}'))
$errLog = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${base64Utf8(errLog)}'))
$command = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${base64Utf8(command)}'))
$exitCode = 0
try {
  Invoke-Expression $command 1>> $outLog 2>> $errLog
  if ($null -ne $global:LASTEXITCODE) {
    $exitCode = [int]$global:LASTEXITCODE
  }
} catch {
  $_ | Out-File -LiteralPath $errLog -Append -Encoding UTF8
  $exitCode = 1
} finally {
  [ordered]@{
    id = '${id}'
    pid = $PID
    finishedAt = (Get-Date).ToString('o')
    exitCode = $exitCode
  } | ConvertTo-Json -Compress | Set-Content -LiteralPath $statusFile -Encoding UTF8
}
exit $exitCode
`;
  await fs.writeFile(outLog, "", { flag: "a" });
  await fs.writeFile(errLog, "", { flag: "a" });
  await fs.writeFile(scriptFile, wrapper, "utf8");
  const powerShellExecutable = await resolvePowerShellExecutable();
  const launcher = `
$ErrorActionPreference = 'Stop'
$scriptFile = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${base64Utf8(scriptFile)}'))
$cwd = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${base64Utf8(resolvedCwd)}'))
$powerShellExecutable = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${base64Utf8(powerShellExecutable)}'))
$p = Start-Process -FilePath $powerShellExecutable -ArgumentList @('-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-File',$scriptFile) -WorkingDirectory $cwd -WindowStyle Hidden -PassThru
[Console]::Out.Write($p.Id)
`;
  const launchResult = await runPowerShell(
        ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodedPowerShell(launcher)],
    { cwd: resolvedCwd, timeoutMs: 15000 },
  );
  if (launchResult.code !== 0) {
    throw new Error(`Failed to start background PowerShell: ${launchResult.stderr || launchResult.stdout}`);
  }
  const pid = Number.parseInt(launchResult.stdout.trim(), 10);
  if (!Number.isFinite(pid)) {
    throw new Error(`Failed to parse background PowerShell PID: ${launchResult.stdout || launchResult.stderr}`);
  }

  const metadata = {
    id,
    pid,
    startedAt: new Date().toISOString(),
    cwd: resolvedCwd,
    commandPreview: command.length > 500 ? `${command.slice(0, 500)}...` : command,
    stdoutLog: outLog,
    stderrLog: errLog,
    statusFile,
    scriptFile,
  };
  await fs.writeFile(metadataFile, JSON.stringify(metadata, null, 2), "utf8");
  return metadata;
}

async function getBackgroundPowershellStatus(id, stdoutBytes = 12000, stderrBytes = 8000) {
  if (!/^[A-Za-z0-9_.:-]+$/.test(id)) {
    throw new Error("Invalid background PowerShell job id.");
  }
  const metadataFile = path.join(RUNTIME_DIR, `background-${id}.json`);
  const metadata = JSON.parse(await fs.readFile(metadataFile, "utf8"));
  const finished = await fs
    .readFile(metadata.statusFile, "utf8")
    .then((content) => JSON.parse(content.replace(/^\uFEFF/, "")))
    .catch((error) => {
      if (error.code === "ENOENT") {
        return null;
      }
      throw error;
    });
  const running = finished ? false : await processIsRunning(metadata.pid);
  return {
    ...metadata,
    running,
    finishedAt: finished?.finishedAt || null,
    exitCode: typeof finished?.exitCode === "number" ? finished.exitCode : null,
    stdoutTail: await readTail(metadata.stdoutLog, stdoutBytes),
    stderrTail: await readTail(metadata.stderrLog, stderrBytes),
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitBackgroundPowershellStatus(id, waitMs = MAX_SYNC_COMMAND_MS, stdoutBytes = 20000, stderrBytes = 12000) {
  const deadline = Date.now() + Math.min(Number(waitMs) || MAX_SYNC_COMMAND_MS, MAX_SYNC_COMMAND_MS);
  let status = await getBackgroundPowershellStatus(id, stdoutBytes, stderrBytes);
  while (status.running && Date.now() < deadline) {
    await sleep(Math.min(5000, Math.max(500, deadline - Date.now())));
    status = await getBackgroundPowershellStatus(id, stdoutBytes, stderrBytes);
  }
  return {
    ...status,
    timedOutWaiting: status.running,
    instruction:
      status.running
        ? "Job is still running. Call wait_powershell_background again until running is false before giving a final answer."
        : "Job finished. Inspect exitCode/stdoutTail/stderrTail before giving a final answer.",
  };
}

function redactPayload(value) {
  if (typeof value === "string") {
    return redactText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactPayload(item));
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, redactPayload(item)]));
  }
  return value;
}

function arrayFromPowerShellJson(value) {
  if (!value) {
    return [];
  }
  if (Array.isArray(value)) {
    return value;
  }
  if (typeof value === "object" && Object.keys(value).length === 0) {
    return [];
  }
  return [value];
}

function normalizeDashboardSystemSnapshot(value) {
  if (!value || typeof value !== "object") {
    return value;
  }
  return {
    ...value,
    tasks: arrayFromPowerShellJson(value.tasks),
    mcpProcesses: arrayFromPowerShellJson(value.mcpProcesses),
    tunnelProcesses: arrayFromPowerShellJson(value.tunnelProcesses),
    stuckGitProcesses: arrayFromPowerShellJson(value.stuckGitProcesses),
  };
}

async function readJsonFile(filePath) {
  const content = await fs.readFile(filePath, "utf8");
  return JSON.parse(content.replace(/^\uFEFF/, ""));
}

async function listDashboardBackgroundJobs() {
  const entries = await fs.readdir(RUNTIME_DIR).catch((error) => {
    if (error.code === "ENOENT") {
      return [];
    }
    throw error;
  });
  const metadataFiles = entries
    .filter((name) => /^background-.+\.json$/.test(name) && !name.endsWith(".status.json"))
    .slice(-80);
  const rows = [];

  for (const name of metadataFiles) {
    const fullPath = path.join(RUNTIME_DIR, name);
    try {
      const stat = await fs.stat(fullPath);
      const metadata = await readJsonFile(fullPath);
      const finished = await readJsonFile(metadata.statusFile).catch((error) => {
        if (error.code === "ENOENT") {
          return null;
        }
        throw error;
      });
      rows.push(
        redactPayload({
          id: metadata.id,
          pid: metadata.pid,
          running: finished ? false : await processIsRunning(metadata.pid),
          startedAt: metadata.startedAt,
          finishedAt: finished?.finishedAt || null,
          exitCode: typeof finished?.exitCode === "number" ? finished.exitCode : null,
          cwd: metadata.cwd,
          commandPreview: metadata.commandPreview,
          metadataUpdatedAt: stat.mtime.toISOString(),
          stdoutTail: await readTail(metadata.stdoutLog, 2500),
          stderrTail: await readTail(metadata.stderrLog, 2500),
        }),
      );
    } catch (error) {
      rows.push({
        id: name.replace(/^background-/, "").replace(/\.json$/, ""),
        error: error.message,
      });
    }
  }

  return rows
    .sort((left, right) => String(right.startedAt || "").localeCompare(String(left.startedAt || "")))
    .slice(0, 12);
}

async function readDashboardLogs() {
  const files = [
    ["Tunnel", "development-server-dev-02-tunnel.log"],
    ["Server stderr", "server.err.log"],
    ["Server stdout", "server.out.log"],
    ["Cloudflared stderr", "cloudflared.err.log"],
  ];

  const logs = [];
  for (const [label, fileName] of files) {
    const fullPath = path.join(RUNTIME_DIR, fileName);
    try {
      const stat = await fs.stat(fullPath);
      logs.push({
        label,
        fileName,
        sizeBytes: stat.size,
        updatedAt: stat.mtime.toISOString(),
        tail: redactText(await readTail(fullPath, 9000)),
      });
    } catch (error) {
      if (error.code !== "ENOENT") {
        logs.push({ label, fileName, error: error.message });
      }
    }
  }
  return logs;
}

async function getDashboardSystemSnapshot() {
  const now = Date.now();
  if (dashboardSystemCache.value && now < dashboardSystemCache.expiresAt) {
    return {
      ...dashboardSystemCache.value,
      cacheAgeMs: now - dashboardSystemCache.value.cachedAtMs,
    };
  }

  if (process.platform !== "win32") {
    return { ok: false, error: "Windows service/task checks are only available on Windows." };
  }

  const taskNamesJson = JSON.stringify(DASHBOARD_TASK_NAMES);
  const script = `
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$taskNames = '${base64Utf8(taskNamesJson)}'
$taskNames = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($taskNames)) | ConvertFrom-Json
function Convert-Date($value) {
  if ($null -eq $value) { return $null }
  try { return ([DateTime]$value).ToString('o') } catch { return [string]$value }
}
$tasks = @()
foreach ($name in $taskNames) {
  $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
  $info = Get-ScheduledTaskInfo -TaskName $name -ErrorAction SilentlyContinue
  $tasks += [pscustomobject]@{
    taskName = $name
    state = if ($task) { [string]$task.State } else { 'Missing' }
    lastTaskResult = if ($info) { $info.LastTaskResult } else { $null }
    lastRunTime = if ($info) { Convert-Date $info.LastRunTime } else { $null }
    nextRunTime = if ($info) { Convert-Date $info.NextRunTime } else { $null }
  }
}
$processes = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
function Select-Proc($items) {
  @($items | Select-Object -First 20 Name,ProcessId,ParentProcessId,@{n='CreationDate';e={Convert-Date $_.CreationDate}},@{n='CommandLine';e={$_.CommandLine}})
}
$mcp = Select-Proc ($processes | Where-Object { $_.Name -eq 'node.exe' -and $_.CommandLine -match 'mcp-dev02-server|src\\\\server.js|src/server.js' })
$tunnel = Select-Proc ($processes | Where-Object { $_.Name -eq 'cloudflared.exe' -and $_.CommandLine -match 'development-server-dev-02|mcp-dev02-server' })
$stuckGit = Select-Proc ($processes | Where-Object { $_.CommandLine -and ($_.CommandLine -match 'git fetch|git push|git-remote-https|git-credential-manager get|powershell.exe .*git') })
[pscustomobject]@{
  ok = $true
  computerName = $env:COMPUTERNAME
  capturedAt = (Get-Date).ToString('o')
  tasks = $tasks
  mcpProcesses = $mcp
  tunnelProcesses = $tunnel
  stuckGitProcesses = $stuckGit
} | ConvertTo-Json -Depth 8 -Compress
`;

  const result = await runPowerShell(
        ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodedPowerShell(script)],
    { cwd: WORKSPACE_ROOT, timeoutMs: 10000 },
  );

  let value;
  try {
    value = JSON.parse(result.stdout || "{}");
    value = normalizeDashboardSystemSnapshot(value);
  } catch {
    value = {
      ok: false,
      error: "Failed to parse Windows status JSON.",
      exitCode: result.code,
      stdout: result.stdout,
      stderr: result.stderr,
    };
  }
  value = redactPayload({
    ...value,
    ok: result.code === 0 && value.ok !== false,
    exitCode: result.code,
    stderr: result.stderr,
    cachedAt: new Date().toISOString(),
    cachedAtMs: now,
    cacheAgeMs: 0,
  });
  dashboardSystemCache = {
    expiresAt: now + 10000,
    value,
  };
  return value;
}

async function getDashboardStatus(transports) {
  const [system, backgroundJobs, logs] = await Promise.all([
    getDashboardSystemSnapshot(),
    listDashboardBackgroundJobs(),
    readDashboardLogs(),
  ]);

  return {
    ok: true,
    now: new Date().toISOString(),
    server: {
      name: SERVER_NAME,
      version: SERVER_VERSION,
      pid: process.pid,
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      uptimeSeconds: Math.round(process.uptime()),
      memory: process.memoryUsage(),
      workspaceRoot: WORKSPACE_ROOT,
      projectRoots: PROJECT_ROOTS,
      runtimeDir: RUNTIME_DIR,
      httpHost: HTTP_HOST,
      httpPort: HTTP_PORT,
      publicMode: PUBLIC_MODE,
    },
    permissions: {
      publicAllowSensitive: PUBLIC_ALLOW_SENSITIVE,
      publicAllowReadonlyCommands: PUBLIC_ALLOW_READONLY_COMMANDS,
      publicAllowWrite: PUBLIC_ALLOW_WRITE,
      publicAllowShell: PUBLIC_ALLOW_SHELL,
      unrestrictedFileAccess: UNRESTRICTED_FILE_ACCESS,
    },
    metrics: {
      startedAt: dashboardMetrics.startedAt,
      httpRequestCount: dashboardMetrics.httpRequestCount,
      mcpRequestCount: dashboardMetrics.mcpRequestCount,
      toolCallCount: dashboardMetrics.toolCallCount,
      toolErrorCount: dashboardMetrics.toolErrorCount,
      activeMcpSessions: Object.keys(transports).length,
      activeToolCalls: Array.from(dashboardMetrics.activeToolCalls.values()).map((call) => ({
        ...call,
        elapsedMs: Date.now() - call.startedAtMs,
      })),
      recentActivity: dashboardMetrics.recentActivity,
    },
    tools: getConfiguredTools(),
    system,
    backgroundJobs,
    logs,
  };
}

function getSyncPowerShellRejection(command) {
  if (LONG_RUNNING_SYNC_COMMAND_PATTERN.test(command)) {
    return (
      "This command looks long-running or server-like. " +
      "Use start_powershell_background, then poll with read_powershell_background."
    );
  }
  if (INTERACTIVE_SYNC_COMMAND_PATTERN.test(command)) {
    return (
      "This command may require network credentials or interactive input. " +
      "Use start_powershell_background for long work, and configure Git credentials/SSH first if needed."
    );
  }
  return "";
}

function hardenPowerShellCommand(command) {
  return [
    "$env:GIT_TERMINAL_PROMPT='0'",
    "$env:GCM_INTERACTIVE='Never'",
    "$env:GIT_ASKPASS=''",
    "$env:SSH_ASKPASS=''",
    "$env:GIT_SSH_COMMAND='ssh -o BatchMode=yes'",
    String(command || ""),
  ].join("; ");
}

async function runPowershellOnServer(command, cwd, timeoutMs) {
  const rejection = getSyncPowerShellRejection(command);
  if (rejection) {
    return {
      exitCode: -2,
      stdout: "",
      stderr: rejection,
      rejected: true,
      useTool: "start_powershell_background",
    };
  }
  const effectiveTimeoutMs = Math.min(Number(timeoutMs) || MAX_SYNC_COMMAND_MS, MAX_SYNC_COMMAND_MS);
  const result = await runPowerShell(
        ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", hardenPowerShellCommand(command)],
    { cwd: resolveExecutionCwd(cwd), timeoutMs: effectiveTimeoutMs },
  );
  return {
    exitCode: result.code,
    stdout: result.stdout,
    stderr: result.stderr,
    timeoutMs: effectiveTimeoutMs,
  };
}

function devAgentRoot() {
  return path.join(WORKSPACE_ROOT, "ABIT_DEV_AGENT");
}

async function assertDevAgentScript(scriptRelativePath) {
  const root = devAgentRoot();
  const scriptPath = path.join(root, scriptRelativePath);
  const rootStat = await fs.stat(root).catch(() => null);
  if (!rootStat?.isDirectory()) {
    throw new Error(`Dev Agent workspace was not found at ${root}.`);
  }
  const scriptStat = await fs.stat(scriptPath).catch(() => null);
  if (!scriptStat?.isFile()) {
    throw new Error(`Dev Agent script was not found at ${scriptPath}.`);
  }
  return { root, scriptPath };
}

async function devAgentHealthCheck() {
  const { root, scriptPath } = await assertDevAgentScript(path.join("scripts", "poll-once.js"));
  const nodeVersion = await runCommand("node", ["--version"], { cwd: root, timeoutMs: 10000 });
  const syntax = await runCommand("node", ["--check", scriptPath], { cwd: root, timeoutMs: 30000 });
  return {
    agentRoot: root,
    pollScript: scriptPath,
    nodeVersion: (nodeVersion.stdout || nodeVersion.stderr).trim(),
    pollScriptSyntaxOk: syntax.code === 0,
    pollScriptSyntaxStdout: syntax.stdout.trim(),
    pollScriptSyntaxStderr: syntax.stderr.trim(),
  };
}

async function devAgentPollOnce(timeoutMs) {
  const { root, scriptPath } = await assertDevAgentScript(path.join("scripts", "poll-once.js"));
  const result = await runCommand("node", [scriptPath], { cwd: root, timeoutMs });
  return {
    agentRoot: root,
    script: scriptPath,
    exitCode: result.code,
    stdout: result.stdout,
    stderr: result.stderr,
  };
}

function createWorkspaceServer() {
  const exposedTools = getConfiguredTools();

  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION,
  });

  const registerTool = (name, config, handler) => {
    if (ALLOWED_TOOLS.size > 0 && !ALLOWED_TOOLS.has(name)) {
      return;
    }
    server.registerTool(name, config, async (...handlerArgs) => {
      const activityId = randomUUID().slice(0, 8);
      const startedAtMs = Date.now();
      const detail = summarizeToolArguments(handlerArgs);
      const activeCall = {
        id: activityId,
        toolName: name,
        detail,
        startedAt: new Date(startedAtMs).toISOString(),
        startedAtMs,
      };
      dashboardMetrics.toolCallCount += 1;
      dashboardMetrics.activeToolCalls.set(activityId, activeCall);
      recordDashboardActivity({ type: "tool", event: "started", toolName: name, detail });
      try {
        const result = await handler(...handlerArgs);
        recordDashboardActivity({
          type: "tool",
          event: "completed",
          toolName: name,
          detail,
          durationMs: Date.now() - startedAtMs,
        });
        return result;
      } catch (error) {
        dashboardMetrics.toolErrorCount += 1;
        recordDashboardActivity({
          type: "tool",
          event: "failed",
          toolName: name,
          detail,
          durationMs: Date.now() - startedAtMs,
          error: redactText(error.message),
        });
        throw error;
      } finally {
        dashboardMetrics.activeToolCalls.delete(activityId);
      }
    });
  };

  registerTool(
    "workspace_info",
    {
      title: "Workspace info",
      description: "Show the configured laptop workspace root and server limits.",
      inputSchema: {},
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async () =>
      text(
        JSON.stringify(
          {
            workspaceRoot: WORKSPACE_ROOT,
            projectRoots: PROJECT_ROOTS,
            serverName: SERVER_NAME,
            serverVersion: SERVER_VERSION,
            maxFileBytes: MAX_FILE_BYTES,
            publicMode: PUBLIC_MODE,
            publicAllowSensitive: PUBLIC_ALLOW_SENSITIVE,
            publicAllowReadonlyCommands: PUBLIC_ALLOW_READONLY_COMMANDS,
            publicAllowWrite: PUBLIC_ALLOW_WRITE,
            publicAllowShell: PUBLIC_ALLOW_SHELL,
            unrestrictedFileAccess: UNRESTRICTED_FILE_ACCESS,
            tools: exposedTools,
          },
          null,
          2,
        ),
      ),
  );

  registerTool(
    "server_inventory",
    {
      title: "ABITS Cloud server inventory",
      description:
        "Verify a fixed ABITS Cloud physical host or Hyper-V VM through its global parent-host route. Read-only: runs only hostname or Get-VM status checks.",
      inputSchema: {
        target: z.enum(Object.keys(INFRA_TARGETS)),
      },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ target }) => {
      const selected = INFRA_TARGETS[target];
      const remoteArgs = [
        "-i",
        INFRA_SSH_KEY,
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=12",
        "-o",
        "StrictHostKeyChecking=yes",
        `${selected.user}@${selected.host}`,
      ];
      if (selected.vm) {
        const escapedVm = selected.vm.replaceAll("'", "''");
        const script = `$vm=Get-VM -Name '${escapedVm}'; [pscustomobject]@{Host=$env:COMPUTERNAME;Name=$vm.Name;State=[string]$vm.State;Status=$vm.Status}|ConvertTo-Json -Compress`;
        remoteArgs.push("powershell", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64"));
      } else {
        remoteArgs.push("hostname");
      }
      const result = await runCommand("ssh.exe", remoteArgs, { timeoutMs: 20000 });
      return text(
        JSON.stringify(
          {
            target,
            label: selected.label,
            globalHost: selected.host,
            route: selected.vm ? `Hyper-V management via ${selected.host}` : `Direct SSH to ${selected.host}`,
            exitCode: result.code,
            stdout: result.stdout.trim(),
            stderr: result.stderr.trim(),
          },
          null,
          2,
        ),
      );
    },
  );

  registerTool(
    "list_directory",
    {
      title: "List directory",
      description: "List files and directories under the configured workspace root.",
      inputSchema: {
        path: z.string().default(".").describe("Relative path under the workspace root."),
        depth: z.number().int().min(0).max(3).default(1),
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ path: relativePath, depth }) => text(await listDirectory(relativePath, depth)),
  );

  registerTool(
    "read_text_file",
    {
      title: "Read text file",
      description: "Read a UTF-8 text file under the configured workspace root.",
      inputSchema: {
        path: z.string().min(1).describe("Relative file path under the workspace root."),
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ path: relativePath }) => {
      const fullPath = resolveWorkspacePath(relativePath);
      assertPublicPathAllowed(fullPath);
      const stat = await fs.stat(fullPath);
      if (!stat.isFile()) {
        throw new Error("Path is not a file.");
      }
      if (stat.size > MAX_FILE_BYTES) {
        throw new Error(`File is too large (${stat.size} bytes). Limit is ${MAX_FILE_BYTES} bytes.`);
      }
      return text(await fs.readFile(fullPath, "utf8"));
    },
  );

  registerTool(
    "search_workspace",
    {
      title: "Search workspace",
      description: "Search text under the configured workspace root using ripgrep.",
      inputSchema: {
        query: z.string().min(1).max(200),
        glob: z.string().max(120).optional().describe("Optional rg glob, for example *.py."),
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ query, glob }) => text(await searchWorkspace(query, glob)),
  );

  registerTool(
    "erpnext_task_count",
    {
      title: "ERPNext task count",
      description:
        "Count ERPNext Task records by status using local server-side credentials. Does not expose the ERPNext URL or credentials.",
      inputSchema: {
        status: z.string().min(1).max(40).default("Open").describe("ERPNext Task status to count."),
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ status }) => text(JSON.stringify(await fetchErpnextTaskCount(status), null, 2)),
  );

  if (!PUBLIC_MODE || PUBLIC_ALLOW_WRITE) {
    registerTool(
      "create_directory",
      {
        title: "Create directory",
        description:
          "Create a directory. In deployment mode this accepts absolute paths such as C:\\apps\\myapp.",
        inputSchema: {
          path: z.string().min(1).describe("Directory path. Relative paths resolve under the workspace root."),
        },
      },
      async ({ path: targetPath }) => {
        const fullPath = resolveWorkspacePath(targetPath);
        assertProjectRootAllowed(fullPath, "create_directory");
        await fs.mkdir(fullPath, { recursive: true });
        return text(JSON.stringify({ created: fullPath }, null, 2));
      },
    );

    registerTool(
      "write_text_file",
      {
        title: "Write text file",
        description:
          "Write or append a UTF-8 text file. In deployment mode this accepts absolute paths such as C:\\apps\\myapp\\.env.",
        inputSchema: {
          path: z.string().min(1).describe("File path. Relative paths resolve under the workspace root."),
          content: z.string().describe("UTF-8 file content to write."),
          append: z.boolean().default(false).describe("Append instead of overwriting."),
          createParents: z.boolean().default(true).describe("Create parent directories if needed."),
        },
      },
      async ({ path: targetPath, content, append, createParents }) => {
        const fullPath = resolveWorkspacePath(targetPath);
        assertProjectRootAllowed(fullPath, "write_text_file");
        if (createParents) {
          await fs.mkdir(path.dirname(fullPath), { recursive: true });
        }
        if (append) {
          await fs.appendFile(fullPath, content, "utf8");
        } else {
          await fs.writeFile(fullPath, content, "utf8");
        }
        return text(JSON.stringify({ path: fullPath, bytes: Buffer.byteLength(content, "utf8"), append }, null, 2));
      },
    );
  }

  if (!PUBLIC_MODE || PUBLIC_ALLOW_SHELL) {
    registerTool(
      "dev_agent_health_check",
      {
        title: "Dev Agent health check",
        description:
          "Check the local ABIT_DEV_AGENT workspace, Node.js runtime, and poll-once.js syntax without modifying ERPNext tasks.",
        inputSchema: {},
        annotations: { readOnlyHint: true, openWorldHint: false },
      },
      async () => text(JSON.stringify(await devAgentHealthCheck(), null, 2)),
    );

    registerTool(
      "dev_agent_poll_once",
      {
        title: "Run Dev Agent poll once",
        description:
          "Run the local ABIT_DEV_AGENT scripts/poll-once.js PM cycle once on this MCP server. This may update ERPNext task status/comments according to the agent script.",
        inputSchema: {
          timeoutMs: z.number().int().min(1000).max(600000).default(300000),
        },
        annotations: { openWorldHint: false },
      },
      async ({ timeoutMs }) => text(JSON.stringify(await devAgentPollOnce(timeoutMs), null, 2)),
    );

    registerTool(
      "run_server_powershell",
      {
        title: "Run server-side PowerShell",
        description:
          "Execute a PowerShell command on the MCP server host and return stdout/stderr. For long work, prefer this tool with a larger timeoutMs. If a background job is started, do not give a final answer until wait_powershell_background/read_powershell_background shows running=false.",
        inputSchema: {
          command: z.string().min(1).max(8000),
          cwd: z.string().default(WORKSPACE_ROOT).describe("Working directory on the laptop MCP server host."),
          timeoutMs: z.number().int().min(1000).max(MAX_SYNC_COMMAND_MS).default(Math.min(30000, MAX_SYNC_COMMAND_MS)),
        },
        annotations: { openWorldHint: false },
      },
      async ({ command, cwd, timeoutMs }) => text(JSON.stringify(await runPowershellOnServer(command, cwd, timeoutMs), null, 2)),
    );

    registerTool(
      "run_powershell",
      {
        title: "Run PowerShell",
        description:
          "Execute a PowerShell command on the laptop MCP server host for implementation, build, restore, and deployment work. Use the requested project path as cwd. Do not give a final answer until the command has actually completed and verification output has been inspected.",
        inputSchema: {
          command: z.string().min(1).max(8000),
          cwd: z.string().default(WORKSPACE_ROOT).describe("Working directory. Absolute paths are allowed in deployment mode."),
          timeoutMs: z.number().int().min(1000).max(MAX_SYNC_COMMAND_MS).default(Math.min(30000, MAX_SYNC_COMMAND_MS)),
        },
        annotations: { openWorldHint: false },
      },
      async ({ command, cwd, timeoutMs }) => text(JSON.stringify(await runPowershellOnServer(command, cwd, timeoutMs), null, 2)),
    );

    registerTool(
      "start_powershell_background",
      {
        title: "Start PowerShell background process",
        description:
          "Start a long-running PowerShell command on the MCP server host. This only starts work; it does not complete the task. After calling this, you must call wait_powershell_background or read_powershell_background until running=false before giving any final answer.",
        inputSchema: {
          command: z.string().min(1).max(8000),
          cwd: z.string().default(WORKSPACE_ROOT).describe("Working directory. Absolute paths are allowed in deployment mode."),
        },
      },
      async ({ command, cwd }) => text(JSON.stringify(await startBackgroundPowershell(command, cwd), null, 2)),
    );

    registerTool(
      "read_powershell_background",
      {
        title: "Read background PowerShell job",
        description:
          "Poll a background PowerShell job started by start_powershell_background. If running=true, continue polling or call wait_powershell_background; do not give a final answer yet.",
        inputSchema: {
          id: z.string().min(1).max(120),
          stdoutBytes: z.number().int().min(1000).max(50000).default(12000),
          stderrBytes: z.number().int().min(1000).max(30000).default(8000),
        },
      },
      async ({ id, stdoutBytes, stderrBytes }) =>
        text(JSON.stringify(await getBackgroundPowershellStatus(id, stdoutBytes, stderrBytes), null, 2)),
    );

    registerTool(
      "wait_powershell_background",
      {
        title: "Wait for background PowerShell job",
        description:
          "Wait for a background PowerShell job to finish and return output tails. Use this immediately after start_powershell_background for restore/build/publish/test tasks, and repeat until running=false before final response.",
        inputSchema: {
          id: z.string().min(1).max(120),
          waitMs: z.number().int().min(1000).max(MAX_SYNC_COMMAND_MS).default(Math.min(120000, MAX_SYNC_COMMAND_MS)),
          stdoutBytes: z.number().int().min(1000).max(50000).default(20000),
          stderrBytes: z.number().int().min(1000).max(30000).default(12000),
        },
      },
      async ({ id, waitMs, stdoutBytes, stderrBytes }) =>
        text(JSON.stringify(await waitBackgroundPowershellStatus(id, waitMs, stdoutBytes, stderrBytes), null, 2)),
    );
  }

  if (!PUBLIC_MODE || PUBLIC_ALLOW_READONLY_COMMANDS) {
    registerTool(
      "run_readonly_powershell",
      {
        title: "Run read-only PowerShell",
        description: "Run a restricted, read-oriented PowerShell command in the workspace.",
        inputSchema: {
          command: z.string().min(1).max(1000),
        },
      },
      async ({ command }) => {
        if (BLOCKED_COMMAND_PATTERN.test(command) || /[>|;]/.test(command)) {
          throw new Error("Command rejected by the read-only safety filter.");
        }
        const result = await runPowerShell([
          "-NoLogo",
          "-NoProfile",
          "-NonInteractive",
          "-ExecutionPolicy",
          "Bypass",
          "-Command",
          command,
        ]);
        return text(
          [`exitCode: ${result.code}`, result.stdout.trim(), result.stderr ? `stderr:\n${result.stderr.trim()}` : ""]
            .filter(Boolean)
            .join("\n"),
        );
      },
    );
  }

  return server;
}

function renderDashboardHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${SERVER_NAME} MCP Dashboard</title>
  <style>
    :root {
      color-scheme: light;
      --bg: #f5f7fa;
      --panel: #ffffff;
      --text: #17202c;
      --muted: #64748b;
      --line: #d8dee8;
      --blue: #2563eb;
      --green: #16803c;
      --amber: #b45309;
      --red: #b91c1c;
      --ink: #0f172a;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--text);
      letter-spacing: 0;
    }
    header {
      position: sticky;
      top: 0;
      z-index: 5;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding: 16px 24px;
      border-bottom: 1px solid var(--line);
      background: rgba(255, 255, 255, 0.94);
      backdrop-filter: blur(10px);
    }
    h1 {
      margin: 0;
      font-size: 19px;
      font-weight: 700;
      letter-spacing: 0;
    }
    h2 {
      margin: 0 0 12px;
      font-size: 15px;
      font-weight: 700;
      letter-spacing: 0;
    }
    button, input {
      font: inherit;
    }
    button {
      min-height: 36px;
      border: 1px solid var(--line);
      border-radius: 6px;
      background: #ffffff;
      color: var(--ink);
      padding: 0 12px;
      cursor: pointer;
    }
    button.primary {
      border-color: var(--blue);
      background: var(--blue);
      color: #ffffff;
    }
    main {
      width: min(1440px, 100%);
      margin: 0 auto;
      padding: 20px 24px 40px;
    }
    .toolbar {
      display: flex;
      align-items: center;
      gap: 10px;
      color: var(--muted);
      font-size: 13px;
      white-space: nowrap;
    }
    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      min-height: 28px;
      border-radius: 999px;
      padding: 0 10px;
      font-size: 12px;
      font-weight: 700;
      border: 1px solid var(--line);
      background: #ffffff;
    }
    .ok { color: var(--green); border-color: #a7f3d0; background: #ecfdf3; }
    .warn { color: var(--amber); border-color: #fed7aa; background: #fff7ed; }
    .bad { color: var(--red); border-color: #fecaca; background: #fff1f2; }
    .muted { color: var(--muted); }
    .auth {
      margin-bottom: 18px;
      padding: 14px;
      border: 1px solid #fed7aa;
      border-radius: 8px;
      background: #fff7ed;
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .auth[hidden] { display: none; }
    .auth input {
      width: min(420px, 100%);
      min-height: 36px;
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 0 10px;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(12, 1fr);
      gap: 14px;
    }
    .metric {
      grid-column: span 3;
      min-height: 96px;
      padding: 14px;
      border: 1px solid var(--line);
      border-radius: 8px;
      background: var(--panel);
    }
    .metric .label {
      font-size: 12px;
      color: var(--muted);
      text-transform: uppercase;
      font-weight: 700;
    }
    .metric .value {
      margin-top: 10px;
      font-size: 24px;
      font-weight: 750;
      color: var(--ink);
      overflow-wrap: anywhere;
    }
    .panel {
      grid-column: span 6;
      border: 1px solid var(--line);
      border-radius: 8px;
      background: var(--panel);
      min-width: 0;
    }
    .panel.wide { grid-column: span 12; }
    .panel-body { padding: 14px; }
    table {
      width: 100%;
      border-collapse: collapse;
      table-layout: fixed;
      font-size: 13px;
    }
    th, td {
      padding: 9px 8px;
      border-bottom: 1px solid #edf1f6;
      text-align: left;
      vertical-align: top;
      overflow-wrap: anywhere;
    }
    th {
      color: var(--muted);
      font-size: 12px;
      font-weight: 700;
      text-transform: uppercase;
      background: #f8fafc;
    }
    code, pre {
      font-family: "Cascadia Mono", Consolas, "Liberation Mono", monospace;
      font-size: 12px;
    }
    pre {
      margin: 0;
      max-height: 260px;
      overflow: auto;
      white-space: pre-wrap;
      word-break: break-word;
      border: 1px solid #e5eaf1;
      border-radius: 6px;
      background: #0f172a;
      color: #dce7f3;
      padding: 10px;
    }
    .stack { display: grid; gap: 12px; }
    .inline-list {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    .tag {
      display: inline-flex;
      align-items: center;
      min-height: 24px;
      border: 1px solid var(--line);
      border-radius: 999px;
      padding: 0 8px;
      background: #f8fafc;
      font-size: 12px;
      color: var(--ink);
    }
    .log-title {
      display: flex;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 8px;
      color: var(--muted);
      font-size: 12px;
    }
    .empty {
      color: var(--muted);
      padding: 12px 0;
    }
    @media (max-width: 980px) {
      header { align-items: flex-start; flex-direction: column; }
      main { padding: 16px; }
      .metric, .panel { grid-column: span 12; }
      .toolbar { flex-wrap: wrap; white-space: normal; }
    }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>${SERVER_NAME} MCP Dashboard</h1>
      <div class="muted" id="subtitle">Loading server status</div>
    </div>
    <div class="toolbar">
      <span id="overall" class="status-pill">Loading</span>
      <span id="updated">Never refreshed</span>
      <button id="refresh">Refresh</button>
    </div>
  </header>
  <main>
    <section id="auth" class="auth" hidden>
      <strong>Dashboard token required.</strong>
      <input id="tokenInput" type="password" autocomplete="off" placeholder="Paste MCP public token">
      <button id="saveToken" class="primary">Unlock</button>
      <button id="clearToken">Clear</button>
    </section>
    <section class="grid" id="metrics"></section>
    <section class="grid" style="margin-top:14px">
      <section class="panel">
        <div class="panel-body">
          <h2>Service Status</h2>
          <div id="serviceStatus"></div>
        </div>
      </section>
      <section class="panel">
        <div class="panel-body">
          <h2>Tools</h2>
          <div id="tools"></div>
        </div>
      </section>
      <section class="panel wide">
        <div class="panel-body">
          <h2>Active And Recent Activity</h2>
          <div id="activity"></div>
        </div>
      </section>
      <section class="panel wide">
        <div class="panel-body">
          <h2>Background PowerShell Jobs</h2>
          <div id="jobs"></div>
        </div>
      </section>
      <section class="panel wide">
        <div class="panel-body">
          <h2>Runtime Logs</h2>
          <div id="logs" class="stack"></div>
        </div>
      </section>
    </section>
  </main>
  <script>
    (function () {
      var storageKey = "mcp-dashboard-token:" + location.host;
      var params = new URLSearchParams(location.search);
      var queryToken = params.get("token") || "";
      var token = queryToken || localStorage.getItem(storageKey) || "";
      if (queryToken) {
        localStorage.setItem(storageKey, queryToken);
        history.replaceState(null, "", location.pathname);
      }

      function byId(id) { return document.getElementById(id); }
      function arr(value) { return Array.isArray(value) ? value : (value ? [value] : []); }
      function esc(value) {
        return String(value == null ? "" : value).replace(/[&<>"']/g, function (char) {
          return ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char];
        });
      }
      function fmtBytes(value) {
        var bytes = Number(value || 0);
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
        return (bytes / 1024 / 1024).toFixed(1) + " MB";
      }
      function fmtSeconds(value) {
        var seconds = Number(value || 0);
        var h = Math.floor(seconds / 3600);
        var m = Math.floor((seconds % 3600) / 60);
        var s = seconds % 60;
        return (h ? h + "h " : "") + (m ? m + "m " : "") + s + "s";
      }
      function fmtTime(value) {
        if (!value) return "";
        var date = new Date(value);
        return isNaN(date.getTime()) ? String(value) : date.toLocaleString();
      }
      function pillClass(value) {
        var text = String(value || "").toLowerCase();
        if (text === "running" || text === "ready" || text === "ok" || text === "0") return "ok";
        if (text === "missing" || text === "failed" || text === "bad") return "bad";
        return "warn";
      }
      function metric(label, value, detail) {
        return '<div class="metric"><div class="label">' + esc(label) + '</div><div class="value">' + esc(value) +
          '</div><div class="muted">' + esc(detail || "") + '</div></div>';
      }
      function apiUrl() {
        var url = new URL("/dashboard/api/status", location.origin);
        if (token) url.searchParams.set("token", token);
        return url.toString();
      }
      function setAuth(show) {
        byId("auth").hidden = !show;
        byId("tokenInput").value = token;
      }
      async function load() {
        try {
          var headers = token ? { Authorization: "Bearer " + token } : {};
          var response = await fetch(apiUrl(), { headers: headers, cache: "no-store" });
          if (response.status === 401) {
            setAuth(true);
            byId("overall").className = "status-pill warn";
            byId("overall").textContent = "Token required";
            return;
          }
          if (!response.ok) throw new Error("HTTP " + response.status);
          var data = await response.json();
          setAuth(false);
          render(data);
        } catch (error) {
          byId("overall").className = "status-pill bad";
          byId("overall").textContent = "Dashboard error";
          byId("serviceStatus").innerHTML = '<div class="empty">' + esc(error.message) + '</div>';
        }
      }
      function render(data) {
        var system = data.system || {};
        var metrics = data.metrics || {};
        var server = data.server || {};
        var tasks = arr(system.tasks);
        var stuckGit = arr(system.stuckGitProcesses);
        var mcpProcesses = arr(system.mcpProcesses);
        var tunnelProcesses = arr(system.tunnelProcesses);
        var statusOk = data.ok && system.ok !== false && stuckGit.length === 0 && mcpProcesses.length > 0;
        byId("overall").className = "status-pill " + (statusOk ? "ok" : "warn");
        byId("overall").textContent = statusOk ? "Operational" : "Needs attention";
        byId("updated").textContent = "Updated " + fmtTime(data.now);
        byId("subtitle").textContent = server.workspaceRoot + " - PID " + server.pid + " - uptime " + fmtSeconds(server.uptimeSeconds);
        byId("metrics").innerHTML =
          metric("MCP sessions", metrics.activeMcpSessions || 0, "Open streamable HTTP sessions") +
          metric("Tool calls", metrics.toolCallCount || 0, (metrics.toolErrorCount || 0) + " failed") +
          metric("MCP requests", metrics.mcpRequestCount || 0, (metrics.httpRequestCount || 0) + " total HTTP") +
          metric("Memory", fmtBytes((server.memory || {}).rss), "RSS, Node " + (server.nodeVersion || ""));

        byId("serviceStatus").innerHTML =
          '<table><thead><tr><th>Name</th><th>State</th><th>Last result</th><th>Last run</th></tr></thead><tbody>' +
          tasks.map(function (task) {
            return '<tr><td>' + esc(task.taskName) + '</td><td><span class="status-pill ' + pillClass(task.state) + '">' + esc(task.state) +
              '</span></td><td>' + esc(task.lastTaskResult) + '</td><td>' + esc(fmtTime(task.lastRunTime)) + '</td></tr>';
          }).join("") +
          '<tr><td>MCP node processes</td><td colspan="3">' + esc(mcpProcesses.length) + '</td></tr>' +
          '<tr><td>Cloudflared processes</td><td colspan="3">' + esc(tunnelProcesses.length) + '</td></tr>' +
          '<tr><td>Stuck Git credential processes</td><td colspan="3"><span class="status-pill ' + (stuckGit.length ? "bad" : "ok") + '">' + esc(stuckGit.length) + '</span></td></tr>' +
          '</tbody></table>';

        byId("tools").innerHTML = '<div class="inline-list">' + arr(data.tools).map(function (tool) {
          return '<span class="tag">' + esc(tool) + '</span>';
        }).join("") + '</div>';

        var active = arr(metrics.activeToolCalls);
        var recent = arr(metrics.recentActivity).slice(0, 25);
        byId("activity").innerHTML =
          (active.length ? '<h2>Active Calls</h2><table><thead><tr><th>Tool</th><th>Detail</th><th>Started</th><th>Elapsed</th></tr></thead><tbody>' +
            active.map(function (call) {
              return '<tr><td>' + esc(call.toolName) + '</td><td><code>' + esc(call.detail || "") + '</code></td><td>' + esc(fmtTime(call.startedAt)) + '</td><td>' + esc(call.elapsedMs + " ms") + '</td></tr>';
            }).join("") + '</tbody></table>' : '<div class="empty">No active tool calls.</div>') +
          '<h2 style="margin-top:16px">Recent Events</h2><table><thead><tr><th>Time</th><th>Type</th><th>Event</th><th>Detail</th><th>Duration</th></tr></thead><tbody>' +
          recent.map(function (item) {
            return '<tr><td>' + esc(fmtTime(item.timestamp)) + '</td><td>' + esc(item.type) + '</td><td>' + esc(item.event || item.status || "") +
              '</td><td>' + esc([item.toolName, item.detail || item.path || item.error].filter(Boolean).join(" - ")) + '</td><td>' + esc(item.durationMs ? item.durationMs + " ms" : "") + '</td></tr>';
          }).join("") + '</tbody></table>';

        var jobs = arr(data.backgroundJobs);
        byId("jobs").innerHTML = jobs.length ? '<table><thead><tr><th>Started</th><th>Status</th><th>Command</th><th>Output tail</th></tr></thead><tbody>' +
          jobs.map(function (job) {
            var status = job.error ? "error" : (job.running ? "running" : "exit " + job.exitCode);
            var output = (job.stderrTail ? "stderr:\\n" + job.stderrTail + "\\n" : "") + (job.stdoutTail || "");
            return '<tr><td>' + esc(fmtTime(job.startedAt)) + '<br><span class="muted">' + esc(job.id) + '</span></td><td><span class="status-pill ' +
              (job.error || job.exitCode ? "warn" : "ok") + '">' + esc(status) + '</span></td><td><code>' + esc(job.commandPreview || job.error || "") +
              '</code><br><span class="muted">' + esc(job.cwd || "") + '</span></td><td><pre>' + esc(output || "(no output)") + '</pre></td></tr>';
          }).join("") + '</tbody></table>' : '<div class="empty">No background jobs recorded.</div>';

        byId("logs").innerHTML = arr(data.logs).map(function (log) {
          return '<section><div class="log-title"><strong>' + esc(log.label) + '</strong><span>' + esc(log.fileName || "") + " - " +
            esc(fmtBytes(log.sizeBytes || 0)) + " - " + esc(fmtTime(log.updatedAt)) + '</span></div><pre>' + esc(log.tail || log.error || "(empty)") +
            '</pre></section>';
        }).join("") || '<div class="empty">No logs available.</div>';
      }

      byId("refresh").addEventListener("click", load);
      byId("saveToken").addEventListener("click", function () {
        token = byId("tokenInput").value.trim();
        if (token) localStorage.setItem(storageKey, token);
        load();
      });
      byId("clearToken").addEventListener("click", function () {
        token = "";
        localStorage.removeItem(storageKey);
        setAuth(true);
      });
      load();
      setInterval(load, 5000);
    })();
  </script>
</body>
</html>`;
}

function requestHasValidToken(req) {
  if (!PUBLIC_MODE) {
    return true;
  }
  const authorization = req.headers.authorization || "";
  const bearer = authorization.toLowerCase().startsWith("bearer ") ? authorization.slice(7) : "";
  return PUBLIC_TOKENS.has(String(req.query.token || "").trim()) || PUBLIC_TOKENS.has(bearer.trim());
}

function requirePublicToken(req, res) {
  if (requestHasValidToken(req)) {
    return true;
  }
  res.status(401).json({
    jsonrpc: "2.0",
    error: { code: -32001, message: "Unauthorized MCP endpoint" },
    id: null,
  });
  return false;
}

async function startStdio() {
  const server = createWorkspaceServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

async function startHttp() {
  if (PUBLIC_MODE && !Array.from(PUBLIC_TOKENS).some((token) => token.length >= 20)) {
    throw new Error("MCP_PUBLIC_TOKEN or MCP_PUBLIC_TOKENS must include at least one random token of 20+ characters in public mode.");
  }

  const app = createMcpExpressApp({ host: "0.0.0.0" });
  const transports = {};
  const transportLastSeen = {};

  const closeTransport = (sessionId) => {
    const transport = transports[sessionId];
    if (transport) {
      Promise.resolve(transport.close()).catch(() => {});
    }
    delete transports[sessionId];
    delete transportLastSeen[sessionId];
  };

  const sessionCleanupTimer = setInterval(() => {
    const cutoff = Date.now() - MCP_SESSION_TTL_MS;
    for (const [sessionId, lastSeen] of Object.entries(transportLastSeen)) {
      if (lastSeen < cutoff) {
        closeTransport(sessionId);
        recordDashboardActivity({ type: "mcp", event: "expired session", status: sessionId });
      }
    }
  }, Math.min(60000, MCP_SESSION_TTL_MS));
  sessionCleanupTimer.unref?.();

  app.use((req, res, next) => {
    const startedAtMs = Date.now();
    res.on("finish", () => {
      dashboardMetrics.httpRequestCount += 1;
      if (req.path === "/mcp") {
        dashboardMetrics.mcpRequestCount += 1;
      }
      if (!req.path.startsWith("/dashboard")) {
        recordDashboardActivity({
          type: "http",
          event: `${req.method} ${req.path}`,
          status: res.statusCode,
          durationMs: Date.now() - startedAtMs,
        });
      }
    });
    next();
  });

  app.get("/healthz", (_req, res) => {
    res.json({ ok: true, publicMode: PUBLIC_MODE });
  });

  app.get(["/dashboard", "/dashboard/"], (_req, res) => {
    res.type("html").send(renderDashboardHtml());
  });

  app.get("/dashboard/api/status", async (req, res) => {
    if (!requirePublicToken(req, res)) {
      return;
    }
    try {
      res.json(await getDashboardStatus(transports));
    } catch (error) {
      res.status(500).json({
        ok: false,
        error: redactText(error.message),
      });
    }
  });

  app.post("/mcp", async (req, res) => {
    if (!requirePublicToken(req, res)) {
      return;
    }

    try {
      const sessionId = req.headers["mcp-session-id"];
      let transport;

      if (sessionId && transports[sessionId]) {
        transport = transports[sessionId];
        transportLastSeen[sessionId] = Date.now();
      } else if (!sessionId && isInitializeRequest(req.body)) {
        transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: () => randomUUID(),
          enableJsonResponse: true,
          onsessioninitialized: (newSessionId) => {
            transports[newSessionId] = transport;
            transportLastSeen[newSessionId] = Date.now();
          },
        });
        transport.onclose = () => {
          const closedSessionId = transport.sessionId;
          if (closedSessionId) {
            delete transports[closedSessionId];
            delete transportLastSeen[closedSessionId];
          }
        };
        const server = createWorkspaceServer();
        await server.connect(transport);
        await transport.handleRequest(req, res, req.body);
        return;
      } else {
        res.status(400).json({
          jsonrpc: "2.0",
          error: { code: -32000, message: "Bad Request: No valid session ID provided" },
          id: null,
        });
        return;
      }

      await transport.handleRequest(req, res, req.body);
    } catch (error) {
      console.error("Error handling MCP request:", error);
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: "2.0",
          error: { code: -32603, message: "Internal server error" },
          id: null,
        });
      }
    }
  });

  app.get("/mcp", async (req, res) => {
    if (!requirePublicToken(req, res)) {
      return;
    }
    const sessionId = req.headers["mcp-session-id"];
    if (!sessionId || !transports[sessionId]) {
      res.status(400).send("Invalid or missing session ID");
      return;
    }
    transportLastSeen[sessionId] = Date.now();
    await transports[sessionId].handleRequest(req, res);
  });

  app.delete("/mcp", async (req, res) => {
    if (!requirePublicToken(req, res)) {
      return;
    }
    const sessionId = req.headers["mcp-session-id"];
    if (!sessionId || !transports[sessionId]) {
      res.status(400).send("Invalid or missing session ID");
      return;
    }
    transportLastSeen[sessionId] = Date.now();
    await transports[sessionId].handleRequest(req, res);
  });

  app.listen(HTTP_PORT, HTTP_HOST, (error) => {
    if (error) {
      console.error("Failed to start MCP HTTP server:", error);
      process.exit(1);
    }
    console.error(`MCP HTTP server listening on http://${HTTP_HOST}:${HTTP_PORT}/mcp`);
  });

  process.on("SIGINT", async () => {
    for (const sessionId of Object.keys(transports)) {
      await transports[sessionId].close().catch(() => {});
      delete transports[sessionId];
    }
    process.exit(0);
  });
}

if (HTTP_MODE) {
  await startHttp();
} else {
  await startStdio();
}
