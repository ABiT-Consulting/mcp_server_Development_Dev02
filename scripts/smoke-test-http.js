import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const url = process.env.MCP_TEST_URL || "http://127.0.0.1:3876/mcp";
const client = new Client({ name: "http-smoke-test", version: "0.1.0" });
const transport = new StreamableHTTPClientTransport(new URL(url));

await client.connect(transport);

const tools = await client.listTools();
console.log(JSON.stringify(tools.tools.map((tool) => tool.name), null, 2));

const info = await client.callTool({ name: "workspace_info", arguments: {} });
console.log(info.content[0].text);

await client.close();
