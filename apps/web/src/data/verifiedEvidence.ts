import rawVisibility from "@repo-root/visibility.json";
import rawEvidence from "@repo-root/evidence.json";
import { LIVE_ROOT_CHECK_VERIFIED } from "./mainnetProofBundle";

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

export const REPO_URL = "https://github.com/sidecoo/veilroll";
export const DEMO_VIDEO_URL = "https://youtu.be/25lCjJpQidY";

/** Unified full-height 64-hex-digit Poseidon root verified against on-chain getRootHash() / m_index() across 2 BSC RPCs, covering Scopes A, B, and C. */
export const MERKLE_ROOT_PROOF = {
  contract: "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4",
  chain: "BNB Smart Chain Mainnet (chainId 56)",
  blockNumber: 142_755_687,
  totalLeaves: 1576,
  historicalLeaves: 1337,
  historicalBlockRange: "112,880,948 – 139,968,208",
  tailLeaves: 1576 - 1337,
  computedRoot: "0x1eaa737fa81ff0df6aca3acb2a67a6930955299a242a772208b8a05d858c044b",
  scopeLeafIndices: {
    scopeA_L001: 1348,
    scopeB_PR01: 1466,
    scopeC_BatchLegs: [1556, 1557, 1558] as readonly number[],
  },
  endpoints: [
    {
      name: "PublicNode BSC RPC",
      url: "https://bsc-rpc.publicnode.com",
      onChainRoot: "0x1eaa737fa81ff0df6aca3acb2a67a6930955299a242a772208b8a05d858c044b",
      mIndexLeaves: 1576,
      match: true,
    },
    {
      name: "Binance Official Dataseed",
      url: "https://bsc-dataseed.binance.org",
      onChainRoot: "0x1eaa737fa81ff0df6aca3acb2a67a6930955299a242a772208b8a05d858c044b",
      mIndexLeaves: 1576,
      match: true,
    },
  ],
  earlier1363Snapshot: {
    blockNumber: LIVE_ROOT_CHECK_VERIFIED.blockNumber,
    leaves: LIVE_ROOT_CHECK_VERIFIED.leafCount,
    root: LIVE_ROOT_CHECK_VERIFIED.computedRoot,
  },
  earlier1339Snapshot: {
    blockNumber: 140_053_520,
    leaves: 1339,
    root: "0x02e827f4b47104e971486cb02e331adf7fef6b6af521c6955cd5484ef9657eec",
  },
  pinnedSnapshot1337: {
    blockNumber: 140_039_538,
    leaves: 1337,
    root: "0x01a72a7ec7d1d36e619289ec665080e9c6ccb3da3327d0c403ae9d0becafa791",
  },
} as const;

export const HINKAL_FOUR_PATTERNS = [
  {
    id: "public-to-shielded",
    code: "01",
    flow: "Public → Shielded",
    title: "Shield Deposit (deposit)",
    status: "LIVE_MAINNET" as const,
    statusLabel: "TEAM-EXECUTED MAINNET",
    auditScope: "2026-12-18 4-Tx Payroll Bundle (1,576-leaf full-height root verified)",
    provingMode: "Local Groth16 (generateProofRemotely: false)",
    txHash: "0x3e32e6f62f07b63559debf98a4fd79684ecdfee12f95bba7a159d9e0ac972787",
    primaryTxLabel: undefined as string | undefined,
    secondaryTxHash: undefined as string | undefined,
    secondaryTxLabel: undefined as string | undefined,
    contractAddress: undefined as string | undefined,
    detail: "2.00 USDT shielded at block 140,090,452 (local Groth16, generateProofRemotely: false).",
  },
  {
    id: "shielded-to-shielded",
    code: "02",
    flow: "Shielded → Shielded",
    title: "Private Stealth Transfer (transfer)",
    status: "LIVE_MAINNET" as const,
    statusLabel: "TEAM-EXECUTED MAINNET",
    auditScope: "2026-12-18 4-Tx Payroll Bundle (leaf #1,348 in 1,576-leaf root)",
    provingMode: "Local Groth16 (generateProofRemotely: false)",
    txHash: "0xad37a5943957863fbc88f1625c0f44b82c4ab6a7259b33127f014f8e5506ce3d",
    primaryTxLabel: undefined as string | undefined,
    secondaryTxHash: undefined as string | undefined,
    secondaryTxLabel: undefined as string | undefined,
    contractAddress: undefined as string | undefined,
    detail: "0.80 USDT (+ 0.022208 USDT fee) to stealth address at block 140,090,577; Poseidon4 matched 1/1.",
  },
  {
    id: "shielded-to-public",
    code: "03",
    flow: "Shielded → Public",
    title: "Relayed Withdrawal + Refund (withdraw)",
    status: "LIVE_MAINNET" as const,
    statusLabel: "TEAM-EXECUTED MAINNET",
    auditScope: "2026-12-18 4-Tx Payroll Bundle (1,576-leaf full-height root verified)",
    provingMode: "Local Groth16 (generateProofRemotely: false)",
    txHash: "0x2a6ec93dbdcace5a0779505a1fed59cb3645bc25b54666e07f1173915cd85e88",
    primaryTxLabel: "payout" as string | undefined,
    secondaryTxHash: "0x4c725b731185c169ff57e7711a1051534f13a690a9e913093c08edf0af01ef20" as string | undefined,
    secondaryTxLabel: "refund" as string | undefined,
    contractAddress: undefined as string | undefined,
    detail: "0.80 USDT payout (+ 0.020208 USDT fee, blk 140,091,003) + 0.306053 USDT auto-refund (blk 140,091,093).",
  },
  {
    id: "public-to-public",
    code: "04",
    flow: "Public → Public",
    title: "Private Routing (depositAndWithdraw)",
    status: "LIVE_MAINNET" as const,
    statusLabel: "TEAM-EXECUTED MAINNET",
    auditScope: "2026-12-31 1→3 Batch (leaves #1,556–#1,558) + 2026-12-24 PR-01 (leaf #1,466)",
    provingMode: "DepositOnChainUtxos + Hinkal scheduled relayer withdrawal",
    txHash: "0x5cdbbe5dd5220e93a822c34b3dae8e0b9f7fb47d751a68ea2f157feab11c609c",
    primaryTxLabel: "PR-01 dep" as string | undefined,
    secondaryTxHash: "0x21c6f856b9a38a942afda93b581a255896d77fdcdb2ba6c53d0d0502be1fdf4f" as string | undefined,
    secondaryTxLabel: "PR-01 wd" as string | undefined,
    batchTxHash: "0x53b834964821193b9f96e063734d986c8b270790ad4b0273e6c598f68065a28f" as string | undefined,
    batchTxLabel: "1→3 batch" as string | undefined,
    contractAddress: "0x5c678009c53b154dE1baE9a0b6daE5eB9cE902B0",
    detail:
      "Latest 2026-12-31 1→3 equal-denomination batch (0.50 USDT × 3, fresh nonce=0 payer 0x5Fa0…4FBe, 3/3 Poseidon4, blk 142,532,476–612) + 2026-12-24 PR-01 (1.00 USDT, blk 141,260,155–216); 0 wei delta & unified 1,576-leaf root verified.",
  },
] as const;

export const LIVE_BATCH_PRIVATE_ROUTING_PROOF = {
  status: "COMPLETED_AND_RECONCILED" as const,
  date: "2026-12-31",
  chainId: 56,
  hinkalContract: "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4",
  depositOnChainUtxosContract: "0x5c678009c53b154dE1baE9a0b6daE5eB9cE902B0",
  token: "0x55d398326f99059fF775485246999027B3197955",
  payer: "0x5Fa06A15290d32cd803B4229bD742B80bDFd4FBe",
  freshPayerNonceAtStart: 0,
  scheduleId: "559aa239f4219c9a0fe88c6f",
  recipientCount: 3,
  equalDenominationLabel: "0.50 USDT × 3",
  totalNetPayoutUsdt: "1.50",
  totalGrossDepositUsdt: "1.569381177676026075",
  totalHinkalFeeUsdt: "0.069381177676026075",
  perLegFeeUsdt: "0.023127059225342025",
  estimatedTotalNetFeeUsd: "$0.1201",
  requestedDelaySeconds: 300,
  observedDelayRangeLabel: "+58s to +61s",
  depositCommitmentsMatched: 3,
  depositCommitmentsTotal: 3,
  depositTxHash: "0x53b834964821193b9f96e063734d986c8b270790ad4b0273e6c598f68065a28f",
  depositBlock: 142_532_476,
  depositGasUsed: 1_539_265,
  depositTimestampUtc: "2026-12-31T09:04:52Z",
  auditStatus: "PASS" as const,
  auditDifferenceWei: "0",
  auditReportHash: "30302f07552f345e9ca1cf13514641e572a2b04ab2b6890ac3f9ff8dc4d574eb",
  withdrawals: [
    {
      index: 1,
      recipient: "0x4528B241D927c51BeB9A5aaf570C28C7a5C0A065",
      recipientShort: "0x4528…A065",
      netPayoutUsdt: "0.50",
      relayerFeeUsdt: "0.023127059225342025",
      txHash: "0x27e2637a68b3659a7ce4b0b4d6db8e8ab728b25776840e56e3a3e335af03d428",
      block: 142_532_605,
      logIndex: 467,
      timestampUtc: "2026-12-31T09:05:50Z",
      delaySecondsObserved: 58,
      nullifier: "0x1f1d8478393e7e15452daa71f907944d16f5be03b4d78b708c16d6472baeaab8",
    },
    {
      index: 2,
      recipient: "0x952E9a777a713dB643EdA2Cb0210162A904Ff074",
      recipientShort: "0x952E…f074",
      netPayoutUsdt: "0.50",
      relayerFeeUsdt: "0.023127059225342025",
      txHash: "0x2bcf7b3a3965a6f00a0b4de9d8484b12819727d66f12b15ab30d319d995a5d6d",
      block: 142_532_606,
      logIndex: 195,
      timestampUtc: "2026-12-31T09:05:50Z",
      delaySecondsObserved: 58,
      nullifier: "0x23191e034a600be9a6ef54e29c2f176e6d80ec4e89b0b9870308a78478d0c09a",
    },
    {
      index: 3,
      recipient: "0x9441b91eC5AcF40dDb5B42b9518B12e278BbcF76",
      recipientShort: "0x9441…cF76",
      netPayoutUsdt: "0.50",
      relayerFeeUsdt: "0.023127059225342025",
      txHash: "0xbb2c20ee08774d44a8763975a338574797aa099fecac94fbc661ec2e894e0656",
      block: 142_532_612,
      logIndex: 944,
      timestampUtc: "2026-12-31T09:05:53Z",
      delaySecondsObserved: 61,
      nullifier: "0x20b28893817aab3118acd5b13ba32c6306d9ba9443832c78ae7b75de9a22d029",
    },
  ],
} as const;

export const LIVE_PRIVATE_ROUTING_PROOF = {
  status: "COMPLETED_AND_RECONCILED" as const,
  chainId: 56,
  hinkalContract: "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4",
  depositOnChainUtxosContract: "0x5c678009c53b154dE1baE9a0b6daE5eB9cE902B0",
  token: "0x55d398326f99059fF775485246999027B3197955",
  payer: "0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8",
  recipient: "0xb892BaBCccf960df10f84830060B5287416e2939",
  relayer: "0xB8D5E90d8Baf0650e5b9D6bb988c6dd206F4BaaD",
  scheduleId: "930c0b1a77e6f411751bd091",
  scheduleStatus: "completed" as const,
  netPayoutUsdt: "1.0",
  grossDepositUsdt: "1.024081603456367545",
  hinkalFeeUsdt: "0.024081603456367545",
  totalNetFeeUsd: "$0.0452",
  depositTxHash: "0x5cdbbe5dd5220e93a822c34b3dae8e0b9f7fb47d751a68ea2f157feab11c609c",
  depositBlock: 141_260_155,
  depositGasUsed: 1_022_666,
  depositTimestampUtc: "2026-12-24T17:54:49Z",
  onChainCommitment: "0x27c0014081811e7e47b6ed3d153fa4e583538ed7d27ccc37a9cf927f96daac01",
  withdrawTxHash: "0x21c6f856b9a38a942afda93b581a255896d77fdcdb2ba6c53d0d0502be1fdf4f",
  withdrawBlock: 141_260_216,
  withdrawGasUsed: 503_902,
  withdrawTimestampUtc: "2026-12-24T17:55:16Z",
  nullifier: "0x043d29ffd6046c71915a278c258b8bae812468a9272e718372b9f7b6d9024c0b",
  auditStatus: "PASS" as const,
  auditDifferenceWei: "0",
  auditReportHash: "956a2008c6555133f98fa169b60deab65522e6680eb523aa6c0fb2d86dbfd208",
} as const;

export const LIVE_MAINNET_PROOF = {
  status: "COMPLETED_AND_RECONCILED" as const,
  period: "2026-12-18-mainnet-proof",
  payerAddress: "0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8",
  hinkalContract: "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4",
  coverageBlocks: "140,090,440 – 140,091,110",
  rootCheckBlock: MERKLE_ROOT_PROOF.blockNumber,
  rootCheckLeaves: MERKLE_ROOT_PROOF.totalLeaves,
  rootCheckRoot: MERKLE_ROOT_PROOF.computedRoot,
  rootCheckedReportHash: "4aed045bc0ee2078fc265342d5a5cb25e7e0915e7af9ce65ec6efba032cf7f1c",
  initialReportHash: "8d9055ad4e40ebbbc4edf0ee6b20081ba8b5d1b592e4d064c77260c34fca08d1",
  hinkalApiCallsDuringAudit: 0,
  txs: [
    {
      step: "Deposit (Shield)",
      auditScope: "Scope A · 2026-12-18 4-Tx Shielded Payroll (covered by 1,576-leaf root)",
      originBadge: "TEAM-EXECUTED MAINNET" as const,
      detail: "2.00 USDT shielded (local Groth16, generateProofRemotely: false)",
      block: 140_090_452,
      txHash: "0x3e32e6f62f07b63559debf98a4fd79684ecdfee12f95bba7a159d9e0ac972787",
    },
    {
      step: "Line 1 (L001 · Private Stealth)",
      auditScope: "Scope A · 2026-12-18 4-Tx Shielded Payroll (leaf #1,348 in 1,576-leaf root)",
      originBadge: "TEAM-EXECUTED MAINNET" as const,
      detail: "0.80 USDT + 0.022208592119552979 USDT (≈0.022208) relayer fee; Poseidon4 commitment 0x14216f0d…04e8 matched 1/1",
      block: 140_090_577,
      txHash: "0xad37a5943957863fbc88f1625c0f44b82c4ab6a7259b33127f014f8e5506ce3d",
    },
    {
      step: "Line 2 (L002 · Public Payout)",
      auditScope: "Scope A · 2026-12-18 4-Tx Shielded Payroll (covered by 1,576-leaf root)",
      originBadge: "TEAM-EXECUTED MAINNET" as const,
      detail: "0.80 USDT + 0.020208592119552979 USDT (≈0.020208) relayer fee; ERC-20 Transfer logIndex 519",
      block: 140_091_003,
      txHash: "0x2a6ec93dbdcace5a0779505a1fed59cb3645bc25b54666e07f1173915cd85e88",
    },
    {
      step: "Runner Auto-Refund",
      auditScope: "Scope A · 2026-12-18 4-Tx Shielded Payroll (covered by 1,576-leaf root)",
      originBadge: "TEAM-EXECUTED MAINNET" as const,
      detail: "0.30605255 USDT returned to single-period wallet (0.06262578 USDT total fees, 0.03132167 USDT dust)",
      block: 140_091_093,
      txHash: "0x4c725b731185c169ff57e7711a1051534f13a690a9e913093c08edf0af01ef20",
    },
    {
      step: "Private Routing Deposit (P→P)",
      auditScope: "Scope B · 2026-12-24 2-Tx Private Routing (leaf #1,466 in 1,576-leaf root)",
      originBadge: "TEAM-EXECUTED MAINNET" as const,
      detail: "1.024081603456367545 USDT gross via DepositOnChainUtxos 0x5c67…02B0 (scheduleId 930c0b1a…d091; Poseidon4 0x27c0…ac01 1/1)",
      block: 141_260_155,
      txHash: "0x5cdbbe5dd5220e93a822c34b3dae8e0b9f7fb47d751a68ea2f157feab11c609c",
    },
    {
      step: "Private Routing Withdraw (P→P)",
      auditScope: "Scope B · 2026-12-24 2-Tx Private Routing (covered by 1,576-leaf root)",
      originBadge: "TEAM-EXECUTED MAINNET" as const,
      detail: "1.00 USDT net payout to team test wallet 0xb892…2939 (logIndex 283, 27s after deposit) + 0.024081603456367545 USDT fee ($0.0452 total net; @veilroll/audit PASS)",
      block: 141_260_216,
      txHash: "0x21c6f856b9a38a942afda93b581a255896d77fdcdb2ba6c53d0d0502be1fdf4f",
    },
    {
      step: "1→3 Batch PR Deposit (Fresh nonce=0)",
      auditScope: "Scope C · 2026-12-31 1→3 Batch Private Routing (leaves #1,556–#1,558 in 1,576-leaf root)",
      originBadge: "TEAM-EXECUTED MAINNET" as const,
      detail: "1.569381177676026075 USDT gross (0.50 USDT × 3 + fees) from fresh nonce=0 payer 0x5Fa0…4FBe (scheduleId 559aa239…8c6f; 3/3 Poseidon4 matched)",
      block: 142_532_476,
      txHash: "0x53b834964821193b9f96e063734d986c8b270790ad4b0273e6c598f68065a28f",
    },
    {
      step: "1→3 Batch PR Withdraw #1 (0.50 USDT)",
      auditScope: "Scope C · 2026-12-31 1→3 Batch Private Routing (relayed leg 1/3 · 1,576-leaf root)",
      originBadge: "TEAM-EXECUTED MAINNET" as const,
      detail: "0.50 USDT net to operator test wallet 0x4528…A065 (logIndex 467, +58s) + 0.023127059225342025 USDT relayer fee (@veilroll/audit PASS, 0 wei delta)",
      block: 142_532_605,
      txHash: "0x27e2637a68b3659a7ce4b0b4d6db8e8ab728b25776840e56e3a3e335af03d428",
    },
    {
      step: "1→3 Batch PR Withdraw #2 (0.50 USDT)",
      auditScope: "Scope C · 2026-12-31 1→3 Batch Private Routing (relayed leg 2/3 · 1,576-leaf root)",
      originBadge: "TEAM-EXECUTED MAINNET" as const,
      detail: "0.50 USDT net to operator test wallet 0x952E…f074 (logIndex 195, +58s) + 0.023127059225342025 USDT relayer fee (@veilroll/audit PASS, 0 wei delta)",
      block: 142_532_606,
      txHash: "0x2bcf7b3a3965a6f00a0b4de9d8484b12819727d66f12b15ab30d319d995a5d6d",
    },
    {
      step: "1→3 Batch PR Withdraw #3 (0.50 USDT)",
      auditScope: "Scope C · 2026-12-31 1→3 Batch Private Routing (relayed leg 3/3 · 1,576-leaf root)",
      originBadge: "TEAM-EXECUTED MAINNET" as const,
      detail: "0.50 USDT net to operator test wallet 0x9441…cF76 (logIndex 944, +61s) + 0.023127059225342025 USDT relayer fee (@veilroll/audit PASS, 0 wei delta)",
      block: 142_532_612,
      txHash: "0xbb2c20ee08774d44a8763975a338574797aa099fecac94fbc661ec2e894e0656",
    },
  ],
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
} as const;

export const CORE_TEST_SUMMARY = {
  coreTests: 25,
  coreFiles: 2,
  auditTests: 182,
  auditFiles: 13,
  runnerTests: 50,
  runnerFiles: 4,
  mcpTests: 7,
  mcpFiles: 1,
  backendTotal: 264,
  failed: 0,
  verifiedDate: "2027-01-01",
} as const;
