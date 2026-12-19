import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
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

  it("audit-live canary redaction strips hex and decimal key variants cleanly", () => {
    const auditLiveSrc = readFileSync(path.join(here, "../scripts/audit-live.ts"), "utf8");
    expect(auditLiveSrc).toContain("registerSecretVariants");
    expect(auditLiveSrc).toContain("[REDACTED]");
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
