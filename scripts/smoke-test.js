import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const transport = new StdioClientTransport({
  command: process.execPath,
  args: [path.join(root, "src", "server.js")],
  env: {
    ...process.env,
    MCP_WORKSPACE_ROOT: path.resolve(root, ".."),
  },
});

const client = new Client({ name: "smoke-test", version: "0.1.0" });
await client.connect(transport);

const tools = await client.listTools();
console.log(JSON.stringify(tools.tools.map((tool) => tool.name), null, 2));

const info = await client.callTool({ name: "workspace_info", arguments: {} });
console.log(info.content[0].text);

await client.close();
