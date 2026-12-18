import rawVisibility from "@repo-root/visibility.json";
import rawEvidence from "@repo-root/evidence.json";

export interface VisibilityFact {
  fact: string;
  visible_to: string[];
  granted_to?: string[];
  how: string;
}

export interface VisibilityData {
  actors: string[];
  facts: VisibilityFact[];
}

export interface EvidenceEntry {
  kind: "tx" | "test" | "audit" | "benchmark" | "proof" | "route";
  chain: string;
  ref: string;
  what: string;
  at: string;
}

export const VISIBILITY_DATA = rawVisibility as VisibilityData;
export const EVIDENCE_ITEMS = rawEvidence as EvidenceEntry[];

export const MERKLE_ROOT_PROOF = {
  contract: "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4",
  chain: "BNB Smart Chain Mainnet (chainId 56)",
  blockNumber: 140_053_520,
  totalLeaves: 1339,
  historicalLeaves: 1337,
  historicalBlockRange: "112,880,948 – 139,968,208",
  tailLeaves: 2,
  tailBlocks: [140_049_047, 140_049_345],
  computedRoot: "0x2e827f4b47104e971486cb02e331adf7fef6b6af521c6955cd5484ef9657eec",
  shortRoot: "0x2e827f4b…eec",
  endpoints: [
    {
      name: "PublicNode BSC",
      url: "https://bsc-rpc.publicnode.com",
      onChainRoot: "0x2e827f4b47104e971486cb02e331adf7fef6b6af521c6955cd5484ef9657eec",
      mIndexLeaves: 1339,
      match: true,
    },
    {
      name: "Binance Official Dataseed",
      url: "https://bsc-dataseed.binance.org",
      onChainRoot: "0x2e827f4b47104e971486cb02e331adf7fef6b6af521c6955cd5484ef9657eec",
      mIndexLeaves: 1339,
      match: true,
    },
  ],
  pinnedSnapshot1337: {
    blockNumber: 140_039_538,
    leaves: 1337,
    root: "0x01a72a7ec7d1d36e619289ec665080e9c6ccb3da3327d0c403ae9d0becafa791",
  },
} as const;

export const MAINNET_EXPOSURE_SLICE = {
  windowLabel: "2026-12-18 12:19–14:49 UTC+8 (~2.5 hours)",
  blockRange: "140,000,000 – 140,019,999",
  totalUsdtTransfers: 2_055_139,
  batchTransactions: 10_052,
  batchSenders: 486,
  batchRecipients: 42_864,
  batchLegs: 135_308,
  payrollLikeBatches: 96,
  payrollLikePayers: 22,
  payrollLikeRecipients: 992,
  payrollLikeLegs: 3_176,
  medianUsdt: 150,
  p90Usdt: 2_100,
  publicExposurePct: 100,
  heuristicNote:
    "Heuristic: >=80% of legs in a 1-to-many tx between 10 and 5,000 USDT and round integers or >=4 equal amounts. Sample slice only, not a census.",
} as const;

export interface MutationFileRow {
  file: string;
  scorePct: number;
  killedAndTimeout: number;
  survived: number;
  noCoverage: number;
}

export const STRYKER_MUTATION_AUDIT = {
  overallScorePct: 94.86,
  totalMutants: 1706,
  killedAndTimeout: 1586,
  survived: 79,
  noCoverage: 7,
  runtimeErrors: 34,
  date: "2026-12-18",
  files: [
    { file: "src/commitment.ts", scorePct: 100.0, killedAndTimeout: 41, survived: 0, noCoverage: 0 },
    { file: "src/manifest.ts", scorePct: 97.13, killedAndTimeout: 473, survived: 14, noCoverage: 0 },
    { file: "src/reconcile.ts", scorePct: 96.91, killedAndTimeout: 564, survived: 18, noCoverage: 0 },
    { file: "src/txparse.ts", scorePct: 92.91, killedAndTimeout: 118, survived: 8, noCoverage: 1 },
    { file: "src/merkle.ts", scorePct: 90.8, killedAndTimeout: 158, survived: 16, noCoverage: 0 },
    { file: "src/events.ts", scorePct: 88.89, killedAndTimeout: 232, survived: 23, noCoverage: 6 },
  ] as MutationFileRow[],
} as const;

export const MAINNET_DRY_RUN_PROOF = {
  contract: "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4",
  token: "0x55d398326f99059fF775485246999027B3197955",
  calldataBytes: 3364,
  timeStamp: "1797581218",
  depositAmount: "0.1 USDT (100000000000000000 wei)",
  commitmentSnippet: "0x2a33e4de…ad900d",
  recomputedMatch: "1 / 1 MATCH",
  signed: false,
  sent: false,
  provingMode: "generateProofRemotely: false (local proving in Node)",
  liveSingleTxSlot: {
    status: "PENDING_LIVE_MAINNET_RUN",
    budgetCap: "1–2 USDT (executed via dual-armed veilroll CLI; funds swept back to treasury)",
    txHash: null as string | null,
  },
} as const;

export const CORE_TEST_SUMMARY = {
  auditTests: 173,
  auditFiles: 11,
  runnerTests: 39,
  runnerFiles: 3,
  coreTotal: 212,
} as const;
