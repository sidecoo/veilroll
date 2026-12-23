#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createVeilrollMcpServer, parseServerGuardPolicyJson } from "./server.js";

async function main(): Promise<void> {
  const envPolicyJson = process.env.VEILROLL_MCP_POLICY_JSON;
  const overrides = envPolicyJson ? parseServerGuardPolicyJson(envPolicyJson) : undefined;
  const server = createVeilrollMcpServer(overrides);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((e) => {
  console.error((e as Error).message);
  process.exit(1);
});
