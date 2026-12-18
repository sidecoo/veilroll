// Key verification: build (never send, never sign real funds) a deposit with the SDK for a fresh,
// zero-balance random wallet, then check that the audit modules recompute the calldata commitments.
// NOTE: the SDK initialisation sends the random wallet address to Hinkal's /monitor (known, accepted).
import { createRequire } from "node:module";
import { mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Wallet, JsonRpcProvider } from "ethers";
import { decryptNote } from "../src/decrypt.js";
import { recomputeOutputCommitment } from "../src/commitment.js";
import { parseHinkalTx } from "../src/txparse.js";
import { UserKeys, initCrypto } from "../src/sdk.js";

const require_ = createRequire(import.meta.url);
const { prepareEthersHinkal } = require_("@hinkal/common/providers/prepareEthersHinkal");
const USDT = "0x55d398326f99059fF775485246999027B3197955";
const AMOUNT = 10n ** 17n; // 0.1 USDT, never sent

const dir = mkdtempSync(path.join(tmpdir(), "veilroll-verify-"));
const cacheFile = path.join(dir, "hinkalCache.json");
try {
  await initCrypto();
  const provider = new JsonRpcProvider("https://bsc-rpc.publicnode.com", 56);
  const wallet = Wallet.createRandom().connect(provider); // in memory only
  const hinkal = await prepareEthersHinkal(wallet, { generateProofRemotely: false, useFileCache: true, cacheFilePath: cacheFile });
  const res = await hinkal.deposit(56, [USDT], [AMOUNT], false, true);
  const data: string = typeof res === "string" ? res : res.data;
  const to: string = res.to ?? "";
  console.log("calldata bytes:", (data.length - 2) / 2, "to:", to);

  const parsed = parseHinkalTx({ from: wallet.address, to, input: data }, { status: "0x1", logs: [] });
  const c = parsed.circom!;
  console.log("kind:", parsed.kind, "problems:", parsed.problems.join("; ") || "none");
  console.log("timeStamp:", c.timeStamp.toString(), "amountChanges:", c.amountChanges.map(String), "tokens:", c.tokens);
  console.log("onChainCreation:", c.onChainCreation, "outputs:", c.outputs.length);

  const key = hinkal.getNullifyingKey();
  let verified = 0;
  for (const [i, o] of c.outputs.entries()) {
    const note = (await decryptNote(key, o.encryptedOutput, { isPositive: true })) ?? (await decryptNote(key, o.encryptedOutput, { isPositive: false }));
    if (!note) {
      console.log(`output ${i}: not decryptable with the wallet key`);
      continue;
    }
    // Present this note as the recipient's private address (stealth, H0, H1, encryption key) and recompute the commitment from scratch.
    const H1 = UserKeys.getH1FromH0(note.H0, key);
    const addr = [note.stealthAddress, note.H0[0], note.H0[1], H1[0], H1[1], UserKeys.getEncryptionKeyPair(key).publicKey].join(",");
    const re = await recomputeOutputCommitment({ amount: note.amount, token: note.token, recipientPrivateAddress: addr, timeStamp: c.timeStamp });
    const eq = re === o.commitment && note.commitment === o.commitment;
    if (eq) verified++;
    console.log(`output ${i}: amount=${note.amount} token=${note.token} kind=${note.kind} noteTimeStamp=${note.timeStamp} calldataTimeStamp=${c.timeStamp}`);
    console.log(`  calldata commitment  = 0x${o.commitment.toString(16)}`);
    console.log(`  recomputed           = 0x${re.toString(16)}  ${eq ? "MATCH" : "MISMATCH"}`);
    console.log(`  nullifier (own key)  = 0x${note.nullifier.toString(16)}`);
  }
  console.log(`RESULT: ${verified}/${c.outputs.length} calldata commitments reproduced`);
} finally {
  rmSync(dir, { recursive: true, force: true });
  console.log("cache dir removed:", !existsSync(dir));
}
process.exit(0);
