#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createVeilrollMcpServer } from "./server.js";

async function main(): Promise<void> {
  const server = createVeilrollMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((e) => {
  console.error((e as Error).message);
  process.exit(1);
});
