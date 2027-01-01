# `@veilroll/mcp` — Zero-Secret Offline MCP Server

Model Context Protocol (`stdio`) server exposing Veilroll's purely offline verification, contractor proof-of-payment, and shallow-pool Privacy Firewall tools to AI assistants (Claude Desktop, Claude Code, Cursor, etc.).

## Security Architecture (Why Zero-Secret & Offline-Only)

| Property | Official `@hinkal/mcp` (`0.0.8`) | Hot-Wallet Agent MCPs | **`@veilroll/mcp`** |
|---|---|---|---|
| Key custody | Server-side custodial wallet | Hot spending key in env (`AGENT_PRIVATE_KEY`) | **Zero secrets** (no private keys, no viewing keys, no mnemonics) |
| File system reads | Reads/writes keystore files | Reads local recipient/payout files | **Zero file I/O** (content strings only; eliminates path traversal) |
| Outbound network | Calls `api.hinkal.io` / enclave | Calls RPC + Hinkal + relayer | **Zero network calls** (verified with runtime network-blocking tests & esbuild dependency-graph assertions) |
| Prompt-injection containment | N/A | N/A | Payer-supplied strings (`payee`, `memo`, `lineId`) are stripped, truncated to 64 chars, and quarantined under `untrusted_text`. Because the server has zero write/spend/network authority, prompt injection cannot move funds or exfiltrate keys; it can at most try to mislead the host LLM's summary. |

> For full viewing-key live chain scanning (zero Hinkal API calls, dual BSC RPCs), run the dedicated offline CLI `npm run audit:live -w packages/audit` directly outside any LLM process so your `nullifyingKey` never enters an AI runtime or cleartext MCP config file.

## Tools (5 Purely Offline Tools — `@hinkal/mcp@0.0.8` Zero-Key Gateway)

1. **`veilroll_verify_bundle`**: Validates a `veilroll/v2/audit-bundle` JSON content string across all 3 trust tiers (raw RPC receipt ABI decoding + Poseidon4 commitment recomputation + post-July-2026 double-spend invariants + optional corporate EIP-191 delegation + auditor attestation checks).
2. **`veilroll_verify_payslip`**: Verifies a contractor's single-line Proof-of-Payment slip (`veilroll/v1/payment-proof` or fixed-capacity padded `veilroll/v2/payment-proof`) with optional expected employer/corporate treasury binding and income threshold check (`amount >= minThresholdWei`).
3. **`veilroll_plan_payroll`**: Runs RFC 4180 CSV validation, per-line/total/journal cap checks, Hinkal 6-UTXO guardrails, BSC mainnet shallow-pool Privacy Firewall, and anti-25 bps `flatFee` Fixed-Denomination Auto-Splitting + Poisson Randomized Delay Scheduling (`15m / 30m / 1h / 24h`).
4. **`veilroll_guard_hinkal_mcp_call`**: Zero-key server-policy security gateway for `@hinkal/mcp@0.0.8` AI Agent tool calls (`deposit`, `private_transfer`, `private_send`, `withdraw`, `private_swap`, `x402`). Enforces operator-owned caps (`VEILROLL_MCP_POLICY_JSON`) and server-pinned token decimals; recursively & cross-field hard-rejects private keys, viewing keys, or 12/24-word mnemonics; detects 25 bps `flatFee` amount-inversion leaks and emits standard-denomination + Poisson split schedules with a canonical parameter integrity digest (`ticket_authentication: "UNAUTHENTICATED_INTEGRITY_DIGEST"`, `never_auto_signs: true`).
5. **`veilroll_verify_attestation_and_delegation`**: Pure offline verifier for `Hinkal-Protocol/Hinkal-API-Enclave` Sigstore/cosign or DSSE attestations (`digest.txt` + `bundle.json`, pure-JS Fulcio Intermediate CA P-384 + Rekor v1 SET P-256 + leaf P-256 + exact `enclave-api-attestation.yml@refs/heads/production-api-v1` SAN + OID `.14` ref) and Corporate Legal Entity EIP-191 Delegation Certificates (`veilroll/v3/corporate-delegation`).

## Claude Desktop / MCP Client Config Example

*(Uses `npx -y tsx` with an absolute path — no non-standard `cwd` field required.)*

```json
{
  "mcpServers": {
    "veilroll-offline": {
      "command": "npx",
      "args": ["-y", "tsx", "/absolute/path/to/veilroll/packages/mcp/src/cli.ts"]
    }
  }
}
```
