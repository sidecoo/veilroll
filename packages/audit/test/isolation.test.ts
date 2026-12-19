import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { hexlify } from "ethers";
import { buildAccountNotes, TREE_OFFSET } from "../src/decrypt.js";
import { Utxo, encryptUtxo, initCrypto } from "../src/sdk.js";
import { recomputeOutputCommitment } from "../src/commitment.js";
import { USDT, here, privateAddressFor, testKey } from "./helpers.js";

describe("the auditor never talks to Hinkal", () => {
  it("source and audit-live script import no SDK provider/enclave/relayer/snapshot/monitor module or private keys", () => {
    const dir = path.join(here, "../src");
    for (const f of readdirSync(dir)) {
      const code = readFileSync(path.join(dir, f), "utf8");
      const code2 = code.replace(/\/\/.*$/gm, "");
      expect(code2, f).not.toMatch(/prepare(Ethers|Wagmi|Tron|Solana)Hinkal|providers\/|enclave|relayer\/|snapshot|monitor|API\//i);
    }
    const auditLive = readFileSync(path.join(here, "../scripts/audit-live.ts"), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "");
    expect(auditLive, "audit-live.ts").not.toMatch(/prepare(Ethers|Wagmi|Tron|Solana)Hinkal|providers\/|enclave|relayer\/|snapshot|monitor|API\//i);
    expect(auditLive, "audit-live.ts").not.toMatch(/VEILROLL_KEY_FILE|privateKey|new\s+Wallet\b/i);
    expect(auditLive, "audit-live.ts").toMatch(/redactText/);
  });

  it("audit-live behavioral canary test strips hex and decimal key variants on CLI error output", { timeout: 20_000 }, () => {
    const canaryHex = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    const canaryDec = BigInt(canaryHex).toString(10);
    const badSpk = `${canaryDec},not-a-valid-coord`;
    const scriptPath = path.join(here, "../scripts/audit-live.ts");
    const tsxCli = path.join(here, "../../../node_modules/tsx/dist/cli.mjs");
    const run = spawnSync(
      process.execPath,
      [
        tsxCli,
        scriptPath,
        "--manifest",
        path.join(here, "nonexistent-manifest.csv"),
        "--envelope",
        path.join(here, "nonexistent-envelope.json"),
        "--from-block",
        "100",
        "--to-block",
        "200",
      ],
      {
        env: {
          ...process.env,
          VEILROLL_NULLIFYING_KEY: canaryHex,
          VEILROLL_SPENDING_PUBKEY: badSpk,
        },
        encoding: "utf8",
        timeout: 15_000,
      },
    );
    const combined = `${run.stdout ?? ""}\n${run.stderr ?? ""}`;
    expect(run.status).not.toBe(0);
    expect(combined).not.toContain(canaryHex.slice(2));
    expect(combined).not.toContain(canaryDec);
    // Verify decrypt.ts does not echo invalid spendingPublicKey coordinate text
    const decryptSrc = readFileSync(path.join(here, "../src/decrypt.ts"), "utf8");
    expect(decryptSrc).not.toMatch(/invalid spendingPublicKey coordinate:\s*\$\{/);
  });

  describe("runtime", () => {
    const calls: string[] = [];
    const orig = globalThis.fetch;
    beforeAll(() => {
      globalThis.fetch = vi.fn(async (u: unknown) => {
        calls.push(String(u));
        throw new Error("network disabled in test");
      }) as unknown as typeof fetch;
    });
    afterAll(() => {
      globalThis.fetch = orig;
    });
    it("decrypt + commitment + note history issue zero HTTP requests, and the key is not in any", async () => {
      await initCrypto();
      const key = testKey("payer");
      const u = new Utxo({ amount: 5n, erc20TokenAddress: USDT, nullifyingKey: key, spendingPublicKey: [1n, 2n], timeStamp: "1" });
      await buildAccountNotes(key, [{ commitment: BigInt(u.getCommitment()), index: TREE_OFFSET + 1n, encryptedOutput: hexlify(encryptUtxo(u)), blockNumber: 1, txHash: "0x1", logIndex: 0 }], []);
      await recomputeOutputCommitment({ amount: 1n, token: USDT, recipientPrivateAddress: await privateAddressFor("x"), timeStamp: 1n });
      expect(calls).toEqual([]);
    });
  });
});
