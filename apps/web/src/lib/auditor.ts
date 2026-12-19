import { getAddress } from "ethers";
import {
  HINKAL_BSC,
  TOPIC_TRANSFER,
  USDT_BSC,
  computePoseidonMerkleRoot,
  hex64,
  recomputeCommitmentPoseidon,
  sha256Hex,
  verifyAuditBundle,
  type AuditBundleV2,
} from "@veilroll/core/src/index.js";

export { computePoseidonMerkleRoot, recomputeCommitmentPoseidon, sha256Hex, verifyAuditBundle };

export function hexCommitment(v: bigint): string {
  return hex64(v);
}

export type CheatId =
  | "none"
  | "missing_payout"
  | "tampered_amount"
  | "swapped_private_recipient"
  | "unlisted_outflow"
  | "forged_attestation";

export interface CheatOption {
  id: CheatId;
  label: string;
  shortTag: string;
  description: string;
}

export const CHEAT_OPTIONS: CheatOption[] = [
  {
    id: "none",
    label: "Honest Mainnet Baseline (4 Real Txs)",
    shortTag: "AUTHENTIC",
    description: "Unmodified 2026-12-18 BSC mainnet raw receipts, manifest, and team attestation.",
  },
  {
    id: "missing_payout",
    label: "1. Missing Public Payout (L002)",
    shortTag: "NOT_PAID",
    description: "Strips the ERC-20 Transfer(Hinkal -> L002) log from real BSC receipt 0x2a6e…e88.",
  },
  {
    id: "tampered_amount",
    label: "2. Tampered Private Amount (L001)",
    shortTag: "AMOUNT_MISMATCH",
    description: "Alters L001 from 0.80 to 0.90 USDT in the CSV manifest (breaks EIP-191 root + Poseidon4 commitment).",
  },
  {
    id: "swapped_private_recipient",
    label: "3. Swapped Private Recipient (L001)",
    shortTag: "RECIPIENT_MISMATCH",
    description: "Replaces L001's stealth address in the manifest; Poseidon4 recomputation no longer matches receipt 0xad37…ce3d.",
  },
  {
    id: "unlisted_outflow",
    label: "4. Unlisted Public Outflow",
    shortTag: "UNLISTED_OUTFLOW",
    description: "Injects an unauthorized 0.25 USDT Transfer(Hinkal -> 0xdead…) into real BSC receipt 0x2a6e…e88.",
  },
  {
    id: "forged_attestation",
    label: "5. Forged Tier 3 Auditor Sig",
    shortTag: "ATTESTATION_INVALID",
    description: "Corrupts the EIP-191 signature on Tier 3 auditorAttestation — flips Tier 3 to INVALID and clears rootCheckOk.",
  },
];

function padTopicAddr(addr: string): string {
  return "0x" + addr.toLowerCase().replace(/^0x/, "").padStart(64, "0");
}

/**
 * Mutates a REAL AuditBundleV2 (such as MAINNET_AUDIT_BUNDLE_2026_12_18) so every tamper demonstration
 * executes strictly through @veilroll/core's single verifyAuditBundle() engine (zero duplicate engines).
 */
export function applyMainnetBundleCheat(base: AuditBundleV2, cheat: CheatId): AuditBundleV2 {
  const b = structuredClone(base);
  if (cheat === "none") return b;

  if (cheat === "missing_payout") {
    // Strip the public L002 payout Transfer log from the real L002 BSC receipt (tx 0x2a6e...)
    const l002Rec = b.rpcRecords.find((r) => (r.tx.hash ?? "").toLowerCase().startsWith("0x2a6ec93d"));
    if (l002Rec) {
      const targetTopic = padTopicAddr("0xC4B42a9dE1eFe79A85F27e7B21b3F2D21cD6E2A5");
      // Keep relayer fee Transfer, remove the 0.80 USDT payout Transfer (amount = 800000000000000000 = 0x0b1a2bc2ec500000)
      l002Rec.receipt.logs = l002Rec.receipt.logs.filter((lg) => {
        if (lg.topics[0]?.toLowerCase() !== TOPIC_TRANSFER) return true;
        if (lg.topics[2]?.toLowerCase() === targetTopic) return false;
        const val = BigInt(lg.data || "0x0");
        return val !== 800000000000000000n;
      });
    }
    return b;
  }

  if (cheat === "tampered_amount") {
    b.manifestCsv = b.manifestCsv.replace(",0.80,2026-12-18-private-payroll-proof,", ",0.90,2026-12-18-private-payroll-proof,");
    return b;
  }

  if (cheat === "swapped_private_recipient") {
    b.manifestCsv = b.manifestCsv.replace(
      "0x1d4d974c0aff185dbded09e61a9ee7ac371de0e0fafb26de88bd2889b94cf6dc",
      "0x09d4a7c8b21f5e3904c2a1b8e7f6d5c4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8",
    );
    return b;
  }

  if (cheat === "unlisted_outflow") {
    const l002Rec = b.rpcRecords.find((r) => (r.tx.hash ?? "").toLowerCase().startsWith("0x2a6ec93d"));
    if (l002Rec) {
      l002Rec.receipt.logs.push({
        address: USDT_BSC,
        topics: [TOPIC_TRANSFER, padTopicAddr(HINKAL_BSC), padTopicAddr("0xdead00000000000000000000000000000000beef")],
        data: "0x" + (250000000000000000n).toString(16).padStart(64, "0"),
        logIndex: "0x3e7",
      });
    }
    return b;
  }

  if (cheat === "forged_attestation" && b.auditorAttestation) {
    const sig = b.auditorAttestation.signature;
    b.auditorAttestation.signature = sig.slice(0, -2) + (sig.endsWith("ff") ? "00" : "ff");
    return b;
  }

  return b;
}

// Sample payroll CSV used strictly by the Payer Planner tab (simulated planning only)
export const PRIVATE_ADDR_1 =
  "0x04a8c3f19d7e62b0451c8a9d3e2f7b6041a9c8d7e6f5a4b3c2d1e0f9a8b7c6d5,1042819201,2938475610,4819203745,5920384711,0x7a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff0";
const PRIVATE_ADDR_2 =
  "0x07c1e5b28f3a94d6028e1c4b7a9d3f5e61b2c3d4e5f60718293a4b5c6d7e8f90,2184930219,3847561920,5829103847,6910293847,0x9f8e7d6c5b4a39281706f5e4d3c2b1a0ffeeddccbbaa99887766554433221100";
const PUBLIC_ADDR_3 = getAddress("0xeb77e716bbbcd52c4e767905abd8f6981ff05d1a");
const PUBLIC_ADDR_4 = getAddress("0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1");

export const DEFAULT_PAYROLL_CSV = [
  "seq,lineId,payee,method,address,token,amount,memo,salt",
  `1,PAY-01,Core Protocol Eng,private,"${PRIVATE_ADDR_1}",${USDT_BSC},2400,2026-12 sprint milestone,0x0000000000000000000000000000000000000000000000000000000000000001`,
  `2,PAY-02,Security Reviewer,private,"${PRIVATE_ADDR_2}",${USDT_BSC},1850,2026-12 audit retainer,0x0000000000000000000000000000000000000000000000000000000000000002`,
  `3,PAY-03,Infrastructure Ops,public,${PUBLIC_ADDR_3},${USDT_BSC},1200,2026-12 RPC + CI nodes,0x0000000000000000000000000000000000000000000000000000000000000003`,
  `4,PAY-04,Technical Writer,public,${PUBLIC_ADDR_4},${USDT_BSC},650,2026-12 protocol docs,0x0000000000000000000000000000000000000000000000000000000000000004`,
].join("\n");
