// Connects the runner to the Hinkal SDK (CommonJS entry; the ESM entry does not load in Node because of lodash).
// Nothing here is used by `plan`. `dry-run` only calls `buildDepositTx`.
import { createRequire } from "node:module";
import { chmodSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { Signer } from "ethers";
import { assertValidTxCompletionTime } from "@veilroll/core/src/util.js";
import type { DryRunAdapter, LiveAdapter, RunnerConfig, UnsignedTx } from "./types.js";

const req = createRequire(import.meta.url);

export interface SdkHandle {
  adapter: LiveAdapter;
  nullifyingKey: string;
  /** Payer's BN254 BabyJub spending public key `[x, y]` for own-output stealthAddress verification (G5-01). */
  spendingPublicKey?: [bigint, bigint];
  /** Optional spending/shielded key material exposed by the SDK, registered for secret redaction only. */
  extraSecrets: string[];
  cacheDir: string;
  /** Removes the SDK cache file directory and unregisters signal cleanup handlers. */
  dispose(): void;
}

export function normalizeScheduledTxStatus(
  txs: { status?: string; txHash?: string; transactionHash?: string }[],
): { status: string; txHashes: string[] } {
  const txHashes = txs
    .map((item) => item?.txHash ?? item?.transactionHash)
    .filter((h): h is string => typeof h === "string" && h.length > 0);
  const statuses = txs.map((item) => String(item?.status ?? "pending").toLowerCase());
  let status = "pending";
  if (statuses.some((s) => /fail|revert|error/i.test(s))) {
    status = statuses.find((s) => /fail|revert|error/i.test(s)) ?? "failed";
  } else if (
    txs.length > 0 &&
    txHashes.length === txs.length &&
    statuses.every((s) => s === "completed" || s === "success" || s === "confirmed")
  ) {
    status = "completed";
  } else if (statuses.length > 0) {
    status = statuses[0]!;
  }
  return { status, txHashes };
}

/** The returned object is a LiveAdapter; dry-run code receives it typed as DryRunAdapter only. */
export async function createSdkAdapter(signer: Signer, cfg: RunnerConfig): Promise<SdkHandle> {
  const { prepareEthersHinkal } = req("@hinkal/common/providers/prepareEthersHinkal");
  const dir = mkdtempSync(path.join(tmpdir(), "veilroll-sdk-"));
  try {
    chmodSync(dir, 0o700);
  } catch {
    /* chmod is best-effort on Windows */
  }
  let disposed = false;
  const cleanup = (): void => {
    if (disposed) return;
    disposed = true;
    rmSync(dir, { recursive: true, force: true });
  };
  const onSigInt = (): void => {
    cleanup();
    process.exit(130);
  };
  const onSigTerm = (): void => {
    cleanup();
    process.exit(143);
  };
  process.once("SIGINT", onSigInt);
  process.once("SIGTERM", onSigTerm);

  try {
    const hinkal = await prepareEthersHinkal(signer, {
      generateProofRemotely: false,
      useFileCache: true,
      cacheFilePath: path.join(dir, "hinkalCache.json"),
    });
    const hashOf = (r: unknown): string => {
      if (typeof r === "string") return r;
      const h = (r as { hash?: string; transactionHash?: string } | null)?.hash ?? (r as { transactionHash?: string } | null)?.transactionHash;
      if (!h) throw new Error("the SDK did not return a transaction hash");
      return h;
    };
    const extraSecrets: string[] = [];
    let spendingPublicKey: [bigint, bigint] | undefined;
    try {
      const kp = hinkal.user?.keys?.getSpendingKeyPair?.() ?? hinkal.userKeys?.getSpendingKeyPair?.();
      if (kp?.pubSpendingBJJPoint?.length === 2) {
        spendingPublicKey = [BigInt(kp.pubSpendingBJJPoint[0]), BigInt(kp.pubSpendingBJJPoint[1])];
      }
      const sp = hinkal.user?.keys?.getSpendingPrivateKey?.() ?? hinkal.user?.keys?.getShieldedPrivateKey?.() ?? kp?.privSpendingKey;
      if (typeof sp === "string" && sp.length >= 8) extraSecrets.push(sp);
    } catch {
      /* optional SDK internals */
    }
    const adapter: LiveAdapter = {
      payerAddress: async () => signer.getAddress(),
      async buildDepositTx(amount: bigint): Promise<UnsignedTx> {
        const res = await hinkal.deposit(cfg.chainId, [cfg.token], [amount], false, true);
        if (typeof res === "string") return { to: cfg.hinkal, data: res };
        return { to: String(res.to), data: String(res.data), ...(res.value !== undefined ? { value: String(res.value) } : {}) };
      },
      async deposit(amount) {
        return hashOf(await hinkal.deposit(cfg.chainId, [cfg.token], [amount], false, false));
      },
      // Outflows are passed as negative amounts (the SDK negates them internally); the fee is paid in the same token from the shielded balance.
      async transfer(amount, privateAddress) {
        return hashOf(await hinkal.transfer(cfg.chainId, [cfg.token], [-amount], privateAddress, cfg.token));
      },
      async withdraw(amount, to) {
        return hashOf(await hinkal.withdraw(cfg.chainId, [cfg.token], [-amount], to, false, cfg.token));
      },
      async depositAndWithdraw(recipientAmounts, recipientAddresses, txCompletionTime) {
        // Verified @hinkal/common@0.4.2 Hinkal.depositAndWithdraw signature (takes chainId as first arg).
        // Enforce strict Unix-timestamp guard so relative delays (e.g. 300) can never be silently sent as 1970-01-01.
        const validatedCompletionTime = assertValidTxCompletionTime(txCompletionTime);
        const res = await hinkal.depositAndWithdraw(
          cfg.chainId,
          cfg.token,
          recipientAmounts,
          recipientAddresses,
          validatedCompletionTime,
        );
        const depositTxHash = String(res?.depositTxHash ?? "");
        const scheduleId = String(res?.scheduleId ?? "");
        if (!depositTxHash || !scheduleId) {
          throw new Error("Hinkal depositAndWithdraw did not return depositTxHash and scheduleId");
        }
        return { depositTxHash, scheduleId };
      },
      async checkScheduledStatus(scheduleId) {
        const res = await hinkal.checkSendTransactionStatus(scheduleId);
        const txs = Array.isArray(res?.transactions) ? res.transactions : [];
        return normalizeScheduledTxStatus(txs);
      },
    };
    return {
      adapter,
      nullifyingKey: hinkal.getNullifyingKey(),
      ...(spendingPublicKey ? { spendingPublicKey } : {}),
      extraSecrets,
      cacheDir: dir,
      dispose: () => {
        process.off("SIGINT", onSigInt);
        process.off("SIGTERM", onSigTerm);
        cleanup();
      },
    };
  } catch (e) {
    process.off("SIGINT", onSigInt);
    process.off("SIGTERM", onSigTerm);
    cleanup();
    throw e;
  }
}

export type { DryRunAdapter };
