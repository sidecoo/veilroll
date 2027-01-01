import { Interface, getAddress } from "ethers";
import {
  CORPORATE_DELEGATION_SCHEMA,
  HINKAL_ABI_FRAGMENTS,
  HINKAL_BSC,
  TOPIC_NULLIFIED,
  TOPIC_TRANSFER,
  USDT_BSC,
  computePoseidonMerkleRoot,
  hex64,
  proveLegacyProductSubstitutionDefense,
  recomputeCommitmentPoseidon,
  sha256Hex,
  verifyAuditBundle,
  type AuditBundleV2,
  type CorporateDelegationCert,
} from "@veilroll/core/src/index.js";

export { computePoseidonMerkleRoot, recomputeCommitmentPoseidon, sha256Hex, verifyAuditBundle };

/** Real BN254 modular-inverse demonstration of Hinkal's July 2026 $797K legacy-note py = e * nk bug vs post-July-2026 nk-bound fix. */
export const LEGACY_DOUBLE_SPEND_MATH_DEMO = proveLegacyProductSubstitutionDefense({
  amount: 800_000_000_000_000_000n,
  token: USDT_BSC,
  timeStamp: 1797608350n,
  e: 9876543210123456789n,
  nk: 1234567890987654321n,
  k: 7n,
});

/** Offline pre-signed demo corporate delegation certificate (ephemeral demo treasury signer; NOT an external legal attestation). */
export const DEMO_CORPORATE_DELEGATION_CERT: CorporateDelegationCert = {
  schema: CORPORATE_DELEGATION_SCHEMA,
  fields: {
    chainId: 56,
    hinkalContract: HINKAL_BSC,
    entityId: "example-dao-foundation-demo",
    legalName: "Example DAO Foundation (Offline Demo Cert)",
    treasuryAddress: "0x82276DaF45c13023F0312dEFB01644b3051484a4",
    period: "2026-12-18-mainnet-proof",
    ephemeralPayerAddress: "0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8",
    token: USDT_BSC,
    maxBudgetWei: "2000000000000000000",
    issuedAt: 1797600000,
    expiresAt: 1798204800,
    nonce: "0x9a4b7c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b",
  },
  signature:
    "0x3197f51463094b1e18ca5ed085a8c4e4dcec9f6816c7a57784fb2e7bd972533a633a325cdc6de39b2e49fa4ee48a0fd71ec9a84fbaf705be63112a3587c60f2a1b",
};

export function hexCommitment(v: bigint): string {
  return hex64(v);
}

export type CheatId =
  | "none"
  | "missing_payout"
  | "tampered_amount"
  | "swapped_private_recipient"
  | "unlisted_outflow"
  | "forged_attestation"
  | "legacy_note_double_spend";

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
  {
    id: "legacy_note_double_spend",
    label: "6. Double-Spend Replay + 2026-07 py = e·nk Proof",
    shortTag: "DOUBLE_SPEND_REPLAY",
    description:
      "Injects a pure shielded second spend tx (zero public transfers) replaying L001's exact on-chain nullifier — intercepted solely by Veilroll v4's double-spend invariant (DOUBLE_SPEND_NULLIFIER_REPLAY) — alongside the BN254 modular-inverse proof of Hinkal's July 2026 py = e·nk legacy-note fix.",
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
    // Scope D (2027-01-01 Browser Mode A): strip SD-01 NewCommitment log from 0x46825d51...
    const scopeDRec = b.rpcRecords.find((r) => (r.tx.hash ?? "").toLowerCase().startsWith("0x46825d51"));
    if (scopeDRec) {
      scopeDRec.receipt.logs = scopeDRec.receipt.logs.filter(
        (lg) => lg.topics[0]?.toLowerCase() !== "0xc2e3bd2d00c3cf4d09298e5a0cfd317cf7a6e5bf15d467cfa805a91e1a4a221d",
      );
      return b;
    }
    // Works for 2026-12-31 Wave C2 1->3 Batch (PRB-01), 2026-12-18 (L002), and 2026-12-24 Private Routing (PR-01)
    const targetRec = b.rpcRecords.find(
      (r) =>
        (r.tx.hash ?? "").toLowerCase().startsWith("0x27e2637a") ||
        (r.tx.hash ?? "").toLowerCase().startsWith("0x2a6ec93d") ||
        (r.tx.hash ?? "").toLowerCase().startsWith("0x21c6f856"),
    );
    if (targetRec) {
      const targetTopics = new Set([
        padTopicAddr("0x4528B241D927c51BeB9A5aaf570C28C7a5C0A065"),
        padTopicAddr("0xC4B42a9dE1eFe79A85F27e7B21b3F2D21cD6E2A5"),
        padTopicAddr("0x020A191d34d12A676d0f911199887c9CBaB88491"),
        padTopicAddr("0xb892BaBCccf960df10f84830060B5287416e2939"),
      ]);
      targetRec.receipt.logs = targetRec.receipt.logs.filter((lg) => {
        if (lg.topics[0]?.toLowerCase() !== TOPIC_TRANSFER) return true;
        if (lg.topics[2] && targetTopics.has(lg.topics[2].toLowerCase())) return false;
        const val = BigInt(lg.data || "0x0");
        return val !== 500000000000000000n && val !== 800000000000000000n && val !== 1000000000000000000n;
      });
    }
    return b;
  }

  if (cheat === "tampered_amount") {
    if (b.manifestCsv.includes(",0.50,scope-d-browser-mode-a-2027-01-01,")) {
      b.manifestCsv = b.manifestCsv.replace(
        ",0.50,scope-d-browser-mode-a-2027-01-01,",
        ",0.500000000000000001,scope-d-browser-mode-a-2027-01-01,",
      );
    } else if (b.manifestCsv.includes(",0.50,v6-batch-pr-2026-12-31,")) {
      b.manifestCsv = b.manifestCsv.replace(",0.50,v6-batch-pr-2026-12-31,", ",0.500000000000000001,v6-batch-pr-2026-12-31,");
    } else if (b.manifestCsv.includes(",0.80,2026-12-18-private-payroll-proof,")) {
      b.manifestCsv = b.manifestCsv.replace(",0.80,2026-12-18-private-payroll-proof,", ",0.90,2026-12-18-private-payroll-proof,");
    } else if (b.manifestCsv.includes(",1.00,bsc-mainnet-private-routing,")) {
      b.manifestCsv = b.manifestCsv.replace(",1.00,bsc-mainnet-private-routing,", ",1.25,bsc-mainnet-private-routing,");
    }
    return b;
  }

  if (cheat === "swapped_private_recipient") {
    if (b.manifestCsv.includes("0x2fb5b574714b34d607ab41b343cb81c3b4a56a507ce607defa2fcf683c4d5a45")) {
      b.manifestCsv = b.manifestCsv.replace(
        "0x2fb5b574714b34d607ab41b343cb81c3b4a56a507ce607defa2fcf683c4d5a45",
        "0x09d4a7c8b21f5e3904c2a1b8e7f6d5c4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8",
      );
    } else {
      b.manifestCsv = b.manifestCsv.replace(
        "0x1d4d974c0aff185dbded09e61a9ee7ac371de0e0fafb26de88bd2889b94cf6dc",
        "0x09d4a7c8b21f5e3904c2a1b8e7f6d5c4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8",
      );
    }
    return b;
  }

  if (cheat === "unlisted_outflow") {
    const targetRec = b.rpcRecords.find(
      (r) =>
        (r.tx.hash ?? "").toLowerCase().startsWith("0x46825d51") ||
        (r.tx.hash ?? "").toLowerCase().startsWith("0x27e2637a") ||
        (r.tx.hash ?? "").toLowerCase().startsWith("0x2a6ec93d") ||
        (r.tx.hash ?? "").toLowerCase().startsWith("0x21c6f856"),
    );
    if (targetRec) {
      targetRec.receipt.logs.push({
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

  if (cheat === "legacy_note_double_spend") {
    // Inject a PURE SHIELDED second spend tx (zero public ERC-20 transfers -> cannot be caught by v2 unlisted_outflow!)
    // replaying an existing real on-chain Nullified event so v3's doubleSpendAudit catches DOUBLE_SPEND_NULLIFIER_REPLAY directly.
    const spendRec = b.rpcRecords.find((r) =>
      r.receipt.logs.some((lg) => lg.topics[0]?.toLowerCase() === TOPIC_NULLIFIED),
    );
    const realNullLog = spendRec?.receipt.logs.find((lg) => lg.topics[0]?.toLowerCase() === TOPIC_NULLIFIED);
    const replayedNullHex = realNullLog?.data ?? LEGACY_DOUBLE_SPEND_MATH_DEMO.nullifierOriginal;
    const replayedNull = BigInt(replayedNullHex);
    const relayAddr = "0x389098F4296A42A23D61A58594A543B4177A0643";
    const iface = new Interface(HINKAL_ABI_FRAGMENTS);
    const calldata = iface.encodeFunctionData("transact", [
      [1n, 2n],
      [
        [1n, 2n],
        [3n, 4n],
      ],
      [5n, 6n],
      { tokenNumber: 1, nullifierAmount: 1, outputAmount: 0 },
      {
        rootHashHinkal: 1n,
        rootHashHinkalIndex: 0n,
        erc20TokenAddresses: [USDT_BSC],
        amountChanges: [0n],
        inputNullifiers: [[replayedNull]],
        outCommitments: [[]],
        encryptedOutputs: [[]],
        onChainEncryptedOutput: "0x",
        onChainCreation: [false],
        slippageValues: [0n],
        feeStructure: { feeToken: USDT_BSC, flatFee: 20208000000000000n, variableRate: 0n },
        stealthAddressStructure: { H0x: 0n, H0y: 0n, H1x: 0n, H1y: 0n, stealthAddress: 0n },
        timeStamp: 1797608499n,
        calldataHash: 0n,
        emporiumMessage: 0n,
        publicSignalCount: 1,
        relay: relayAddr,
        externalActionData: { externalAddress: "0x0000000000000000000000000000000000000000", externalActionId: 0n, externalActionMetadata: "0x" },
        hookData: {
          preHookContract: "0x0000000000000000000000000000000000000000",
          postHookContract: "0x0000000000000000000000000000000000000000",
          preHookMetadata: "0x",
          postHookMetadata: "0x",
        },
        originalSender: relayAddr,
        extraData: "0x",
      },
    ]);
    const synthTxHash = "0x7970000000000000000000000000000000000000000000000000000000002026";
    const synthBlockHash = "0x7971111111111111111111111111111111111111111111111111111111112026";
    b.rpcRecords.push({
      tx: {
        hash: synthTxHash,
        from: relayAddr,
        to: HINKAL_BSC,
        input: calldata,
        blockNumber: "0x8598a6f",
        blockHash: synthBlockHash,
      },
      receipt: {
        status: "0x1",
        transactionHash: synthTxHash,
        blockNumber: "0x8598a6f",
        blockHash: synthBlockHash,
        logs: [
          {
            address: HINKAL_BSC,
            topics: [TOPIC_NULLIFIED],
            data: hex64(replayedNull),
            logIndex: "0x1",
          },
        ],
      },
      blockHeader: {
        number: "0x8598a6f",
        hash: synthBlockHash,
        receiptsRoot: "0x" + "79".repeat(32),
        timestamp: "0x6762fa00",
      },
    });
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

/** Realistic non-round contractor salaries for demonstrating Veilroll Anti-flatFee Denomination Splitting. */
export const NON_ROUND_PAYROLL_CSV = [
  "seq,lineId,payee,method,address,token,amount,memo,salt",
  `1,PAY-01,Core Protocol Eng,private,"${PRIVATE_ADDR_1}",${USDT_BSC},1347,2026-12 sprint + bonus,0x0000000000000000000000000000000000000000000000000000000000000011`,
  `2,PAY-02,Security Reviewer,private,"${PRIVATE_ADDR_2}",${USDT_BSC},2890,2026-12 audit retainer,0x0000000000000000000000000000000000000000000000000000000000000012`,
].join("\n");

/** Clean, immediately runnable 1->3 equal-denomination (0.50 USDT x 3) Private Routing default template for /pay. */
export const DEFAULT_PR_BATCH_1_TO_3_CSV = [
  "seq,lineId,payee,method,address,token,amount,memo,salt",
  `1,PRB-01,Protocol Engineer 1,private_routing,${getAddress("0x4528B241D927c51BeB9A5aaf570C28C7a5C0A065")},${USDT_BSC},0.50,equal-denom-batch-pr,0x0000000000000000000000000000000000000000000000000000000000000031`,
  `2,PRB-02,Security Reviewer 2,private_routing,${getAddress("0x952E9a777a713dB643EdA2Cb0210162A904Ff074")},${USDT_BSC},0.50,equal-denom-batch-pr,0x0000000000000000000000000000000000000000000000000000000000000032`,
  `3,PRB-03,Infrastructure Ops 3,private_routing,${getAddress("0x9441b91eC5AcF40dDb5B42b9518B12e278BbcF76")},${USDT_BSC},0.50,equal-denom-batch-pr,0x0000000000000000000000000000000000000000000000000000000000000033`,
].join("\n");

/** Sample 1->2 standard-denomination Hinkal Private Routing CSV using stateless placeholder addresses (replace before live execution). */
export const BATCH_PRIVATE_ROUTING_CSV = [
  "seq,lineId,payee,method,address,token,amount,memo,salt",
  `1,PR-B1,Demo Recipient A (replace address),private_routing,${getAddress("0x000000000000000000000000000000000000dea1")},${USDT_BSC},0.50,v6-batch-private-routing,0x0000000000000000000000000000000000000000000000000000000000000021`,
  `2,PR-B2,Demo Recipient B (replace address),private_routing,${getAddress("0x000000000000000000000000000000000000dea2")},${USDT_BSC},0.50,v6-batch-private-routing,0x0000000000000000000000000000000000000000000000000000000000000022`,
].join("\n");
