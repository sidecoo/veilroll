import { poseidon2, poseidon4 } from "poseidon-lite";
import { BN254_FIELD_PRIME } from "./commitment.js";
import type { ParsedHinkalTx } from "./txparse.js";
import { hex64 } from "./util.js";

/**
 * Post-July-2026 Double-Spend & Nullifier-Replay Invariant Auditor + BN254 `py = e * nk` Explainer.
 *
 * Background (Hinkal July 2026 Legacy-Note Incident):
 * Legacy Hinkal notes derived the stealth fingerprint solely from the product `py = (e * nk) mod p`
 * without binding `nk` independently into the commitment leaf. For any nonzero scalar `k != 1`,
 * substituting `(e' = e * k^-1 mod p, nk' = nk * k mod p)` preserved `py' === py` (identical Merkle leaf)
 * while producing a brand-new nullifier `Poseidon2(commitment, nk') !== Poseidon2(commitment, nk)`.
 *
 * Honest audit scope:
 * - An on-chain legacy `py = e * nk` exploit emits a brand-new nullifier on an attacker's own tx,
 *   so detecting it in a single-period payroll audit requires:
 *     (1) Nullifier uniqueness & calldata-to-log nullifier parity across all audited txs,
 *     (2) Period conservation check (for fresh single-period wallets with openingBalance = 0,
 *         observedOutflows > depositsIn flags an unbacked outflow / multi-spend drain), AND
 *     (3) Post-July-2026 `nk`-bound stealthAddress verification (`G5-01` in `@veilroll/audit`).
 */

export function bn254Mod(a: bigint): bigint {
  const r = a % BN254_FIELD_PRIME;
  return r >= 0n ? r : r + BN254_FIELD_PRIME;
}

export function bn254ModInv(a: bigint): bigint {
  let t = 0n;
  let newT = 1n;
  let r = BN254_FIELD_PRIME;
  let newR = bn254Mod(a);
  if (newR === 0n) throw new Error("zero has no modular inverse in BN254 field");
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error("value is not invertible modulo BN254_FIELD_PRIME");
  return t < 0n ? t + BN254_FIELD_PRIME : t;
}

export interface LegacyProductSubstitutionProof {
  e: bigint;
  nk: bigint;
  py: bigint;
  k: bigint;
  ePrime: bigint;
  nkPrime: bigint;
  pyPrime: bigint;
  productCollision: boolean;
  legacyCommitmentOriginal: string;
  legacyCommitmentForged: string;
  legacyCommitmentsCollide: boolean;
  nullifierOriginal: string;
  nullifierForged: string;
  nullifiersDiffer: boolean;
  nkBoundCommitmentOriginal: string;
  nkBoundCommitmentForged: string;
  nkBoundBlocksSubstitution: boolean;
}

/**
 * Demonstrates the exact BN254 modular-inverse arithmetic behind the July 2026 legacy-note
 * product invariance (`py = e * nk`) vs. post-July-2026 `nk`-bound commitment derivation.
 */
export function proveLegacyProductSubstitutionDefense(args: {
  amount: bigint;
  token: string;
  timeStamp: bigint;
  e: bigint;
  nk: bigint;
  k: bigint;
}): LegacyProductSubstitutionProof {
  const e = bn254Mod(args.e);
  const nk = bn254Mod(args.nk);
  const k = bn254Mod(args.k);
  if (e === 0n || nk === 0n) throw new Error("e and nk must be non-zero in BN254 field");
  if (k <= 1n) throw new Error("substitution scalar k must be > 1 mod BN254_FIELD_PRIME");

  const tok = BigInt(args.token.toLowerCase());
  const py = bn254Mod(e * nk);
  const nkPrime = bn254Mod(nk * k);
  const ePrime = bn254Mod(e * bn254ModInv(k));
  const pyPrime = bn254Mod(ePrime * nkPrime);

  // Legacy vulnerable stealth depends ONLY on py -> identical leaf under (e*k^-1, nk*k)
  const legacyStealthOrig = poseidon2([py, 0n]);
  const legacyStealthForged = poseidon2([pyPrime, 0n]);
  const legacyCommitOrig = poseidon4([args.amount, tok, legacyStealthOrig, args.timeStamp]);
  const legacyCommitForged = poseidon4([args.amount, tok, legacyStealthForged, args.timeStamp]);

  const nullOrig = poseidon2([legacyCommitOrig, nk]);
  const nullForged = poseidon2([legacyCommitForged, nkPrime]);

  // Post-July-2026 fixed stealth binds nk independently: Poseidon2(py, nk)
  const nkBoundStealthOrig = poseidon2([py, nk]);
  const nkBoundStealthForged = poseidon2([pyPrime, nkPrime]);
  const nkBoundCommitOrig = poseidon4([args.amount, tok, nkBoundStealthOrig, args.timeStamp]);
  const nkBoundCommitForged = poseidon4([args.amount, tok, nkBoundStealthForged, args.timeStamp]);

  return {
    e,
    nk,
    py,
    k,
    ePrime,
    nkPrime,
    pyPrime,
    productCollision: py === pyPrime,
    legacyCommitmentOriginal: hex64(legacyCommitOrig),
    legacyCommitmentForged: hex64(legacyCommitForged),
    legacyCommitmentsCollide: legacyCommitOrig === legacyCommitForged,
    nullifierOriginal: hex64(nullOrig),
    nullifierForged: hex64(nullForged),
    nullifiersDiffer: nullOrig !== nullForged,
    nkBoundCommitmentOriginal: hex64(nkBoundCommitOrig),
    nkBoundCommitmentForged: hex64(nkBoundCommitForged),
    nkBoundBlocksSubstitution: nkBoundCommitOrig !== nkBoundCommitForged,
  };
}

export interface DoubleSpendAuditResult {
  ok: boolean;
  uniqueNullifiers: number;
  duplicateNullifiers: { nullifier: string; txHashes: string[] }[];
  nullifierLogMismatches: { txHash: string; detail: string }[];
  /** Tokens where outflows exceed depositsIn + openingBalance (only checked when freshPeriodWallet === true). */
  conservationDeficits: { token: string; depositsIn: bigint; observedOutflows: bigint; deficit: bigint }[];
  duplicateCommitments: { commitment: string; txHashes: string[] }[];
  postJuly2026NoteFormatNote: string;
  problems: string[];
}

/**
 * Audits a set of parsed Hinkal transactions for nullifier replay, calldata-to-log nullifier
 * parity, duplicate commitment re-emission, and (for fresh single-period wallets with 0 opening
 * balance) outflows exceeding period deposits.
 */
export function auditDoubleSpendInvariants(args: {
  txs: ParsedHinkalTx[];
  observedTotals?: {
    token: string;
    depositsIn: bigint;
    linePaid: bigint;
    relayerFees: bigint;
    refundsToPayer: bigint;
    unlistedPublicPayouts: bigint;
  }[];
  /**
   * Set true only when the audited wallet is a fresh single-period identity (opening balance == 0).
   * Set false if the wallet carried a prior shielded opening balance so legitimate prior-balance spends are never misflagged.
   */
  freshPeriodWallet?: boolean;
}): DoubleSpendAuditResult {
  const freshPeriodWallet = args.freshPeriodWallet ?? true;
  const problems: string[] = [];
  const nullifierToTxs = new Map<bigint, string[]>();
  const commitmentToTxs = new Map<bigint, string[]>();
  const nullifierLogMismatches: { txHash: string; detail: string }[] = [];

  for (const tx of args.txs) {
    const seenInTx = new Set<bigint>();
    for (const n of tx.nullified) {
      if (n === 0n) {
        nullifierLogMismatches.push({ txHash: tx.txHash, detail: "zero nullifier emitted in Nullified log" });
        problems.push(`DOUBLE_SPEND_ZERO_NULLIFIER: tx ${tx.txHash} emitted a zero nullifier`);
        continue;
      }
      if (seenInTx.has(n)) {
        problems.push(`DOUBLE_SPEND_NULLIFIER_REPLAY: tx ${tx.txHash} emitted duplicate nullifier ${hex64(n)}`);
      }
      seenInTx.add(n);
      const list = nullifierToTxs.get(n) ?? [];
      list.push(tx.txHash);
      nullifierToTxs.set(n, list);
    }

    if (tx.circom) {
      const nonzeroCalldataNulls = tx.circom.inputNullifiers.filter((n) => n !== 0n);
      const emittedSet = new Set(tx.nullified);
      for (const cn of nonzeroCalldataNulls) {
        if (!emittedSet.has(cn)) {
          const detail = `calldata inputNullifier ${hex64(cn)} missing from receipt Nullified logs`;
          nullifierLogMismatches.push({ txHash: tx.txHash, detail });
          problems.push(`NULLIFIER_LOG_MISMATCH: tx ${tx.txHash}: ${detail}`);
        }
      }
    }

    for (const nc of tx.newCommitments) {
      if (nc.commitment === 0n) continue;
      const list = commitmentToTxs.get(nc.commitment) ?? [];
      list.push(tx.txHash);
      commitmentToTxs.set(nc.commitment, list);
    }
  }

  const duplicateNullifiers: { nullifier: string; txHashes: string[] }[] = [];
  for (const [n, txHashes] of nullifierToTxs) {
    if (txHashes.length > 1) {
      duplicateNullifiers.push({ nullifier: hex64(n), txHashes });
      problems.push(
        `DOUBLE_SPEND_NULLIFIER_REPLAY: nullifier ${hex64(n)} spent ${txHashes.length} times (${txHashes.join(", ")})`,
      );
    }
  }

  const duplicateCommitments: { commitment: string; txHashes: string[] }[] = [];
  for (const [c, txHashes] of commitmentToTxs) {
    if (txHashes.length > 1) {
      duplicateCommitments.push({ commitment: hex64(c), txHashes });
      problems.push(
        `DUPLICATE_COMMITMENT_REPLAY: commitment ${hex64(c)} emitted ${txHashes.length} times (${txHashes.join(", ")})`,
      );
    }
  }

  const conservationDeficits: DoubleSpendAuditResult["conservationDeficits"] = [];
  if (freshPeriodWallet && args.observedTotals) {
    for (const tot of args.observedTotals) {
      if (tot.depositsIn <= 0n) continue;
      const observedOutflows = tot.linePaid + tot.relayerFees + tot.refundsToPayer + tot.unlistedPublicPayouts;
      if (observedOutflows > tot.depositsIn) {
        const deficit = observedOutflows - tot.depositsIn;
        conservationDeficits.push({
          token: tot.token,
          depositsIn: tot.depositsIn,
          observedOutflows,
          deficit,
        });
        problems.push(
          `OUTFLOW_EXCEEDS_PERIOD_DEPOSITS: outflows (${observedOutflows.toString()} wei) exceed fresh-period deposits (${tot.depositsIn.toString()} wei) by ${deficit.toString()} wei (unrecorded opening balance or multi-spend conservation deficit)`,
        );
      }
    }
  }

  return {
    ok: problems.length === 0,
    uniqueNullifiers: nullifierToTxs.size,
    duplicateNullifiers,
    nullifierLogMismatches,
    conservationDeficits,
    duplicateCommitments,
    postJuly2026NoteFormatNote:
      "Enforces unique non-zero nullifiers, calldata-to-log nullifier parity, and fresh-period deposit conservation (complemented by G5-01 nk-bound stealthAddress verification in @veilroll/audit; note that cross-account legacy py=e*nk exploits emit fresh nullifiers on external txs and are prevented at the circuit/note-format layer).",
    problems,
  };
}
