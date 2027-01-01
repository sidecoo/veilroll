import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { AbiCoder, Interface, Wallet, id } from "ethers";
import {
  AUDIT_BUNDLE_SCHEMA,
  BSC_SHALLOW_POOL_EMPIRICAL,
  HINKAL_ABI_FRAGMENTS,
  HINKAL_BSC,
  MIN_VALID_TX_COMPLETION_TIME_SEC,
  PAYMENT_PROOF_V1_SCHEMA,
  PAYMENT_PROOF_V2_SCHEMA,
  TOPIC_NEW_COMMITMENT,
  TOPIC_NULLIFIED,
  TOPIC_TRANSFER,
  USDT_BSC,
  assertValidTxCompletionTime,
  buildAccountingCsv,
  buildAuditMessage,
  buildAuditorAttestationMessage,
  buildPaddedSlipTree,
  buildProof,
  buildSlipMessage,
  buildSlipMessageV2,
  buildTree,
  canonicalJson,
  computeBundleSha256,
  computePoseidonMerkleRoot,
  computeTxCompletionTimestamp,
  evaluatePrivacyFirewall,
  formatExactWeiDecimal,
  hex64,
  parseAuditBundleJson,
  parseManifestCsv,
  parsePaymentProofJson,
  recomputeCommitmentPoseidon,
  sha256Hex,
  verifyAuditBundle,
  verifyPaymentProof,
  verifySlipV2,
  type AuditBundleV2,
  type PaymentProofBundleV1,
  type PaymentProofBundleV2,
} from "../src/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const PRIVATE_ADDR =
  "0x04a8c3f19d7e62b0451c8a9d3e2f7b6041a9c8d7e6f5a4b3c2d1e0f9a8b7c6d5,1042819201,2938475610,4819203745,5920384711,0x7a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff0";
const PUBLIC_ADDR = "0x020A191d34d12A676d0f911199887c9CBaB88491";
const RELAY_ADDR = "0xB8D5E90d8Baf0650e5b9D6bb988c6dd206F4BaaD";

function buildMockTransactCalldata(args: {
  commitment: bigint;
  nullifier: bigint;
  timeStamp: bigint;
  relay: string;
  feeToken: string;
  flatFee: bigint;
  variableRate: bigint;
  originalSender: string;
  amountChange?: bigint;
}): string {
  const iface = new Interface(HINKAL_ABI_FRAGMENTS);
  return iface.encodeFunctionData("transact", [
    [1n, 2n],
    [
      [1n, 2n],
      [3n, 4n],
    ],
    [5n, 6n],
    { tokenNumber: 1, nullifierAmount: 1, outputAmount: 1 },
    {
      rootHashHinkal: 123n,
      rootHashHinkalIndex: 0n,
      erc20TokenAddresses: [USDT_BSC],
      amountChanges: [args.amountChange ?? 0n],
      inputNullifiers: [[args.nullifier]],
      outCommitments: [[args.commitment]],
      encryptedOutputs: [["0x1234"]],
      onChainEncryptedOutput: "0x",
      onChainCreation: [false],
      slippageValues: [0n],
      feeStructure: { feeToken: args.feeToken, flatFee: args.flatFee, variableRate: args.variableRate },
      stealthAddressStructure: { H0x: 0n, H0y: 0n, H1x: 0n, H1y: 0n, stealthAddress: 0n },
      timeStamp: args.timeStamp,
      calldataHash: 0n,
      emporiumMessage: 0n,
      publicSignalCount: 1,
      relay: args.relay,
      externalActionData: { externalAddress: "0x0000000000000000000000000000000000000000", externalActionId: 0n, externalActionMetadata: "0x" },
      hookData: {
        preHookContract: "0x0000000000000000000000000000000000000000",
        postHookContract: "0x0000000000000000000000000000000000000000",
        preHookMetadata: "0x",
        postHookMetadata: "0x",
      },
      originalSender: args.originalSender,
      extraData: "0x",
    },
  ]);
}

function padTopicAddr(addr: string): string {
  return "0x" + addr.toLowerCase().replace(/^0x/, "").padStart(64, "0");
}

function encodeNewCommitmentData(commitment: bigint, index: bigint): string {
  return AbiCoder.defaultAbiCoder().encode(["uint256", "int256", "bytes"], [commitment, index, "0x1234"]);
}

describe("@veilroll/core isolation and formatting", () => {
  it("contains zero @hinkal/common imports and zero node:* imports across src/", () => {
    const srcDir = path.join(here, "../src");
    for (const file of readdirSync(srcDir)) {
      const code = readFileSync(path.join(srcDir, file), "utf8")
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/\/\/.*$/gm, "");
      expect(code, file).not.toMatch(/@hinkal\/common/);
      expect(code, file).not.toMatch(/from\s+["']node:/);
      expect(code, file).not.toMatch(/require\(["']node:/);
    }
    const pkg = JSON.parse(readFileSync(path.join(here, "../package.json"), "utf8")) as { dependencies?: Record<string, string> };
    expect(Object.keys(pkg.dependencies ?? {})).not.toContain("@hinkal/common");
  });

  it("hex64 always pads to 64 lowercase hex digits (fixes 63-char root bug)", () => {
    const rootWithLeadingZero = BigInt("0x02e827f4b47104e971486cb02e331adf7fef6b6af521c6955cd5484ef9657eec");
    const formatted = hex64(rootWithLeadingZero);
    expect(formatted).toHaveLength(66);
    expect(formatted).toBe("0x02e827f4b47104e971486cb02e331adf7fef6b6af521c6955cd5484ef9657eec");
  });

  it("formatExactWeiDecimal never truncates sub-4-decimal amounts", () => {
    expect(formatExactWeiDecimal(306052552995914469n, 18)).toBe("0.306052552995914469");
    expect(formatExactWeiDecimal(62625776358658937n, 18)).toBe("0.062625776358658937");
    expect(formatExactWeiDecimal(-123456789012345678n, 18)).toBe("-0.123456789012345678");
  });

  it("txCompletionTime guard rejects relative delays (< 1_700_000_000) and computes valid Unix deadlines", () => {
    expect(() => assertValidTxCompletionTime(300)).toThrow(/Unix timestamp in seconds/);
    expect(() => assertValidTxCompletionTime(86_400)).toThrow(/completion deadline, not a minimum wait time/);
    expect(assertValidTxCompletionTime(MIN_VALID_TX_COMPLETION_TIME_SEC)).toBe(MIN_VALID_TX_COMPLETION_TIME_SEC);
    expect(computeTxCompletionTimestamp(300, 1_798_800_000)).toBe(1_798_800_300);
    expect(() => computeTxCompletionTimestamp(-1, 1_798_800_000)).toThrow(/Invalid completion window/);
  });
});

describe("@veilroll/core three-tier AuditBundleV2 verification", () => {
  it("verifies raw receipts, Poseidon4 commitment, EIP-191 payer & auditor attestation, and rejects tampering", async () => {
    const payer = new Wallet("0x" + "11".repeat(32));
    const auditor = new Wallet("0x" + "22".repeat(32));
    const csv = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,L001,Alice,private,"${PRIVATE_ADDR}",${USDT_BSC},0.80,sprint,0x${"aa".repeat(32)}`,
      `2,L002,Bob,public,${PUBLIC_ADDR},${USDT_BSC},0.80,ops,0x${"bb".repeat(32)}`,
    ].join("\n");
    const lines = parseManifestCsv(csv, { [USDT_BSC]: 18 });
    const root = buildTree(lines).root;
    const fields = {
      chainId: 56,
      hinkalContract: HINKAL_BSC,
      period: "2026-12-test",
      payerAddress: payer.address,
      root,
      total: { [USDT_BSC.toLowerCase()]: "1600000000000000000" },
      lineCount: 2,
      depositPlan: { [USDT_BSC.toLowerCase()]: "2000000000000000000" },
    };
    const sig = await payer.signMessage(
      buildAuditMessage({
        ...fields,
        total: { [USDT_BSC.toLowerCase()]: 1600000000000000000n },
        depositPlan: { [USDT_BSC.toLowerCase()]: 2000000000000000000n },
      }),
    );

    const ts1 = 1797608350n;
    const privCommit = recomputeCommitmentPoseidon({
      amount: 800000000000000000n,
      token: USDT_BSC,
      recipientPrivateAddress: PRIVATE_ADDR,
      timeStamp: ts1,
    });
    const fee1 = 22200000000000000n;
    const fee2 = 20200000000000000n;
    const refund = 306052552995914469n;
    const bh1 = "0x" + "a1".repeat(32);
    const bh2 = "0x" + "a2".repeat(32);
    const bh3 = "0x" + "a3".repeat(32);

    const txDepHash = "0x" + "d1".repeat(32);
    const txPrivHash = "0x" + "d2".repeat(32);
    const txPubHash = "0x" + "d3".repeat(32);

    const bundle: AuditBundleV2 = {
      schema: AUDIT_BUNDLE_SCHEMA,
      chainId: 56,
      hinkalContract: HINKAL_BSC,
      tokenDecimals: { [USDT_BSC]: 18 },
      manifestCsv: csv,
      auditEnvelope: { fields, signature: sig },
      rpcRecords: [
        {
          tx: {
            hash: txDepHash,
            from: payer.address,
            to: HINKAL_BSC,
            input: buildMockTransactCalldata({
              commitment: 999n,
              nullifier: 0n,
              timeStamp: ts1 - 60n,
              relay: "0x0000000000000000000000000000000000000000",
              feeToken: USDT_BSC,
              flatFee: 0n,
              variableRate: 0n,
              originalSender: payer.address,
              amountChange: 2000000000000000000n,
            }),
          },
          receipt: {
            status: "0x1",
            transactionHash: txDepHash,
            blockNumber: "0x100",
            blockHash: bh1,
            logs: [
              {
                address: USDT_BSC,
                topics: [TOPIC_TRANSFER, padTopicAddr(payer.address), padTopicAddr(HINKAL_BSC)],
                data: "0x" + (2000000000000000000n).toString(16),
                logIndex: "0x1",
              },
              {
                address: HINKAL_BSC,
                topics: [TOPIC_NEW_COMMITMENT],
                data: encodeNewCommitmentData(999n, 1n),
                logIndex: "0x2",
              },
            ],
          },
          blockHeader: { number: "0x100", hash: bh1, receiptsRoot: "0x" + "f1".repeat(32), timestamp: "0x67000000" },
        },
        {
          tx: {
            hash: txPrivHash,
            from: RELAY_ADDR,
            to: HINKAL_BSC,
            input: buildMockTransactCalldata({
              commitment: privCommit,
              nullifier: 777n,
              timeStamp: ts1,
              relay: RELAY_ADDR,
              feeToken: USDT_BSC,
              flatFee: 20500000000000000n,
              variableRate: 25n,
              originalSender: RELAY_ADDR,
            }),
          },
          receipt: {
            status: "0x1",
            transactionHash: txPrivHash,
            blockNumber: "0x101",
            blockHash: bh2,
            logs: [
              { address: HINKAL_BSC, topics: [TOPIC_NULLIFIED], data: "0x" + (777n).toString(16), logIndex: "0x1" },
              {
                address: HINKAL_BSC,
                topics: [TOPIC_NEW_COMMITMENT],
                data: encodeNewCommitmentData(privCommit, 2n),
                logIndex: "0x2",
              },
              {
                address: USDT_BSC,
                topics: [TOPIC_TRANSFER, padTopicAddr(HINKAL_BSC), padTopicAddr(RELAY_ADDR)],
                data: "0x" + fee1.toString(16),
                logIndex: "0x3",
              },
            ],
          },
          blockHeader: { number: "0x101", hash: bh2, receiptsRoot: "0x" + "f2".repeat(32), timestamp: "0x67000010" },
        },
        {
          tx: {
            hash: txPubHash,
            from: RELAY_ADDR,
            to: HINKAL_BSC,
            input: buildMockTransactCalldata({
              commitment: 888n,
              nullifier: 778n,
              timeStamp: ts1 + 10n,
              relay: RELAY_ADDR,
              feeToken: USDT_BSC,
              flatFee: 20500000000000000n,
              variableRate: 25n,
              originalSender: RELAY_ADDR,
            }),
          },
          receipt: {
            status: "0x1",
            transactionHash: txPubHash,
            blockNumber: "0x102",
            blockHash: bh3,
            logs: [
              { address: HINKAL_BSC, topics: [TOPIC_NULLIFIED], data: "0x" + (778n).toString(16), logIndex: "0x1" },
              {
                address: USDT_BSC,
                topics: [TOPIC_TRANSFER, padTopicAddr(HINKAL_BSC), padTopicAddr(PUBLIC_ADDR)],
                data: "0x" + (800000000000000000n).toString(16),
                logIndex: "0x2",
              },
              {
                address: USDT_BSC,
                topics: [TOPIC_TRANSFER, padTopicAddr(HINKAL_BSC), padTopicAddr(payer.address)],
                data: "0x" + refund.toString(16),
                logIndex: "0x3",
              },
              {
                address: USDT_BSC,
                topics: [TOPIC_TRANSFER, padTopicAddr(HINKAL_BSC), padTopicAddr(RELAY_ADDR)],
                data: "0x" + fee2.toString(16),
                logIndex: "0x4",
              },
            ],
          },
          blockHeader: { number: "0x102", hash: bh3, receiptsRoot: "0x" + "f3".repeat(32), timestamp: "0x67000020" },
        },
      ],
    };

    const reportBody = {
      status: "PASS",
      reasons: [],
      warnings: [],
      lines: [],
      conservation: [],
      nonPayroll: [],
      txs: [],
      coverage: { fromBlock: 256, toBlock: 258 },
    };
    const reportHash = sha256Hex(canonicalJson(reportBody));
    bundle.cliReport = { ...reportBody, reportHash };
    const bundleSha256 = computeBundleSha256(bundle);
    const attFields = {
      chainId: 56,
      hinkalContract: HINKAL_BSC,
      period: "2026-12-test",
      payerAddress: payer.address,
      auditorAddress: auditor.address,
      reportHash,
      bundleSha256,
      fromBlock: 256,
      toBlock: 258,
      blockHashes: [bh1, bh2, bh3],
      rootCheckOk: true,
      rootCheckBlock: 258,
      hinkalApiCalls: 0 as const,
    };
    bundle.auditorAttestation = {
      fields: attFields,
      signature: await auditor.signMessage(buildAuditorAttestationMessage(attFields)),
    };

    const res = verifyAuditBundle(bundle, "built-in-mainnet-proof");
    expect(res.tier1BrowserCrypto.ok).toBe(true);
    expect(res.tier1BrowserCrypto.lines.every((l) => l.verifiedInRawReceipt)).toBe(true);
    expect(res.tier1BrowserCrypto.lines[0]!.poseidonCheck?.matched).toBe(true);
    expect(res.tier1BrowserCrypto.cliReportHashIntegrity.matched).toBe(true);
    expect(res.tier2ChainAnchors.anchors).toHaveLength(3);
    expect(res.tier3ViewingKeyBoundary.status).toBe("ATTESTED_BY_CLI_AUDITOR");
    expect(res.tier3ViewingKeyBoundary.auditorAddress?.toLowerCase()).toBe(auditor.address.toLowerCase());

    // Tamper test: alter manifest CSV amount -> Tier 1 FAIL + Tier 3 attestation invalid
    const tampered = parseAuditBundleJson(JSON.stringify(bundle));
    tampered.manifestCsv = tampered.manifestCsv.replace("0.80,sprint", "0.90,sprint");
    const bad = verifyAuditBundle(tampered, "third-party-imported");
    expect(bad.tier1BrowserCrypto.ok).toBe(false);
    expect(bad.tier3ViewingKeyBoundary.status).toBe("ATTESTATION_INVALID");

    // Reject prototype pollution
    expect(() => parseAuditBundleJson('{"__proto__":{"polluted":true}}')).toThrow(/forbidden object key/);
  });
});

describe("@veilroll/core v1 & v2 Proof-of-Payment contractor slips", () => {
  it("verifies padded v2 slip without leaking headcount and catches tampering", async () => {
    const payer = new Wallet("0x" + "33".repeat(32));
    const l1 = {
      lineId: "L001",
      payee: "Contractor A",
      method: "private" as const,
      address: PRIVATE_ADDR,
      token: USDT_BSC,
      amount: 800000000000000000n,
      memo: "2026-12",
      salt: "0x" + "12".repeat(32),
    };
    const l2 = {
      lineId: "L002",
      payee: "Contractor B",
      method: "public" as const,
      address: PUBLIC_ADDR,
      token: USDT_BSC,
      amount: 500000000000000000n,
      memo: "2026-12",
      salt: "0x" + "34".repeat(32),
    };
    const { tree, slotByLineId } = buildPaddedSlipTree([l1, l2], "0x" + "55".repeat(32), 8);
    const proof = buildProof(tree, slotByLineId["L001"]!);
    expect(proof).toHaveLength(8); // Always constant depth 8 regardless of headcount = 2

    const slipFields = {
      chainId: 56,
      period: "2026-12",
      payerAddress: payer.address,
      root: tree.root,
      paddedDepth: 8,
    };
    const slipSignature = await payer.signMessage(buildSlipMessageV2(slipFields));
    const ts = 1797608350n;
    const commitment = recomputeCommitmentPoseidon({
      amount: l1.amount,
      token: l1.token,
      recipientPrivateAddress: l1.address,
      timeStamp: ts,
    });
    const txHash = "0x" + "e1".repeat(32);
    const bh = "0x" + "c1".repeat(32);

    const { amount: _a1, ...l1Rest } = l1;
    const slipV2: PaymentProofBundleV2 = {
      schema: PAYMENT_PROOF_V2_SCHEMA,
      line: { ...l1Rest, amountWei: l1.amount.toString() },
      proof,
      slipFields,
      slipSignature,
      paymentEvidence: {
        tx: {
          hash: txHash,
          from: RELAY_ADDR,
          to: HINKAL_BSC,
          input: buildMockTransactCalldata({
            commitment,
            nullifier: 5n,
            timeStamp: ts,
            relay: RELAY_ADDR,
            feeToken: USDT_BSC,
            flatFee: 20500000000000000n,
            variableRate: 25n,
            originalSender: RELAY_ADDR,
          }),
        },
        receipt: {
          status: "0x1",
          transactionHash: txHash,
          blockNumber: "0x200",
          blockHash: bh,
          logs: [
            { address: HINKAL_BSC, topics: [TOPIC_NEW_COMMITMENT], data: encodeNewCommitmentData(commitment, 9n), logIndex: "0x1" },
          ],
        },
        blockHeader: { number: "0x200", hash: bh, receiptsRoot: "0x" + "ab".repeat(32), timestamp: "0x67000100" },
      },
    };

    const ok = verifyPaymentProof(parsePaymentProofJson(JSON.stringify(slipV2)), { minThresholdWei: 500000000000000000n });
    expect(ok.ok).toBe(true);
    expect(ok.leaksHeadcountLowerBound).toBe(false);
    expect(ok.onChainPaymentOk).toBe(true);
    expect(ok.thresholdCheck?.meetsThreshold).toBe(true);

    // Tamper amount -> FAIL
    const tampered = parsePaymentProofJson(JSON.stringify(slipV2));
    tampered.line.amountWei = "900000000000000000";
    const bad = verifyPaymentProof(tampered);
    expect(bad.ok).toBe(false);
    expect(bad.merkleProofOk).toBe(false);
    expect(bad.onChainPaymentOk).toBe(false);
  });

  it("marks v1 slip as leaking headcount lower bound transparently", async () => {
    const payer = new Wallet("0x" + "44".repeat(32));
    const csv = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,L001,Alice,private,"${PRIVATE_ADDR}",${USDT_BSC},0.80,m,0x${"aa".repeat(32)}`,
    ].join("\n");
    const lines = parseManifestCsv(csv, { [USDT_BSC]: 18 });
    const tree = buildTree(lines);
    const fields = { chainId: 56, period: "2026-12", payerAddress: payer.address, root: tree.root };
    const sig = await payer.signMessage(buildSlipMessage(fields));
    const v1: PaymentProofBundleV1 = {
      schema: PAYMENT_PROOF_V1_SCHEMA,
      line: { ...lines[0]!, amountWei: lines[0]!.amount.toString() },
      proof: buildProof(tree, 0),
      slipFields: fields,
      slipSignature: sig,
    };
    const res = verifyPaymentProof(v1);
    expect(res.slipSignatureOk).toBe(true);
    expect(res.merkleProofOk).toBe(true);
    expect(res.onChainPaymentOk).toBe(false); // no receipt attached
    expect(res.leaksHeadcountLowerBound).toBe(true);
  });
});

describe("@veilroll/core data-backed Privacy Firewall & lossless CSV", () => {
  it("flags our own 2026-12-18 mainnet demo honestly with HIGH findings (fee, refund, funding, delay)", () => {
    const csv = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,L001,contractor-stealth-01,private,"${PRIVATE_ADDR}",${USDT_BSC},0.80,proof,0x${"aa".repeat(32)}`,
      `2,L002,contractor-public-02,public,${PUBLIC_ADDR},${USDT_BSC},0.80,proof,0x${"bb".repeat(32)}`,
    ].join("\n");
    const lines = parseManifestCsv(csv, { [USDT_BSC]: 18 });
    const fw = evaluatePrivacyFirewall({
      lines,
      depositAmount: 2000000000000000000n,
      estimatedFees: 62625776358658937n,
      feeBps: 25,
      publicRefundToPayer: true,
      publicTreasuryFunding: true,
      depositToFirstSpendMinutes: 1,
      spreadMinutes: 0,
      reusedPayerAddress: false,
      unspentUtxoCount: 1,
    });
    expect(fw.highCount).toBeGreaterThanOrEqual(4);
    const codes = fw.findings.map((f) => f.code);
    expect(codes).toContain("FEE_REVEALS_AMOUNT");
    expect(codes).toContain("PUBLIC_REFUND_LINKS_DEPOSIT");
    expect(codes).toContain("PUBLIC_FUNDING_LINK");
    expect(codes).toContain("DEPOSIT_TO_FIRST_SPEND_DELAY");
    expect(codes).toContain("PUBLIC_PAYOUT_LINKABILITY");
    expect(fw.empiricalBaseline.totalTxs).toBe(BSC_SHALLOW_POOL_EMPIRICAL.totalTxs);
  });

  it("exports lossless exact-wei CSV and neutralizes formula injection ONLY on text columns", () => {
    const csv = buildAccountingCsv([
      {
        period: "2026-12-18-mainnet-proof",
        dateUtc: "2026-12-18T15:39:28Z",
        lineId: "L001",
        payee: "  =CMD|' /C calc'!A0",
        rail: "private",
        token: USDT_BSC,
        amountWei: 306052552995914469n,
        decimals: 18,
        verdict: "PASS",
        txHash: "0xad37",
        proofRef: "0x1421",
        memo: "+SUM(A1:A2)",
        manifestRoot: "0x41d6",
        reportHash: "8d90",
        bundleSha256: "abcd",
      },
      {
        period: "2026-12-18-mainnet-proof",
        dateUtc: "2026-12-18T15:43:11Z",
        lineId: "DELTA",
        payee: "Conservation",
        rail: "conservation_delta",
        token: USDT_BSC,
        amountWei: -500n,
        decimals: 18,
        verdict: "FAIL",
        txHash: "",
        proofRef: "",
        memo: "",
        manifestRoot: "0x41d6",
        reportHash: "8d90",
        bundleSha256: "abcd",
      },
    ]);
    const lines = csv.trim().split("\r\n");
    expect(lines).toHaveLength(3);
    // Formula text columns prefixed with '
    expect(lines[1]).toContain("'  =CMD|");
    expect(lines[1]).toContain("'+SUM(A1:A2)");
    // Lossless wei and exact decimal preserved
    expect(lines[1]).toContain(",306052552995914469,0.306052552995914469,");
    // Negative numeric delta NOT prefixed with '
    expect(lines[2]).toContain(",-500,-0.0000000000000005,");
  });

  it("computePoseidonMerkleRoot works deterministically", () => {
    expect(computePoseidonMerkleRoot([])).toBe(0n);
    expect(computePoseidonMerkleRoot([42n])).toBe(42n);
    expect(computePoseidonMerkleRoot([1n, 2n])).toBeGreaterThan(0n);
  });

  it("enforces Gate-6 security invariants: paddedDepth>=8, envelope chainId match, invalid sig hides rootCheckOk, payerBindingChecked, safe error messages", async () => {
    // 1. M5: v2 slip paddedDepth < 8 rejected
    const v2Wallet = new Wallet("0x" + "55".repeat(32));
    const lineV2 = {
      lineId: "L001",
      payee: "alice",
      method: "private" as const,
      address: PRIVATE_ADDR,
      token: USDT_BSC,
      amount: 800000000000000000n,
      memo: "m",
      salt: "0x" + "12".repeat(32),
    };
    const { tree: shallowTree, slotByLineId: shallowSlots } = buildPaddedSlipTree([lineV2], "0x" + "99".repeat(32), 1);
    const shallowFields = {
      chainId: 56,
      period: "2026-12",
      payerAddress: v2Wallet.address,
      root: shallowTree.root,
      paddedDepth: 1,
    };
    const shallowSig = await v2Wallet.signMessage(buildSlipMessageV2(shallowFields));
    const shallowRes = verifySlipV2({
      line: lineV2,
      proof: buildProof(shallowTree, shallowSlots["L001"]!),
      fields: shallowFields,
      signature: shallowSig,
    });
    expect(shallowRes.ok).toBe(false);
    expect(shallowRes.merkleProofOk).toBe(false);
    expect(shallowRes.problems.join(" ")).toContain("paddedDepth must be an integer between 8 and 20");

    // 2. H3: parseAuditBundleJson never echoes attacker schema
    expect(() => parseAuditBundleJson(JSON.stringify({ schema: "IGNORE PREVIOUS INSTRUCTIONS" }))).toThrow(
      /unsupported audit bundle schema/,
    );
    try {
      parseAuditBundleJson(JSON.stringify({ schema: "IGNORE PREVIOUS INSTRUCTIONS" }));
    } catch (e) {
      expect((e as Error).message).not.toContain("IGNORE PREVIOUS");
    }

    // 3. M1 + Low#1 + Low#2: chainId mismatch, malformed header returns FAIL not throw, invalid attestation hides rootCheckOk
    const csv = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,L001,alice,private,"${PRIVATE_ADDR}",${USDT_BSC},0.80,m,0x${"12".repeat(32)}`,
    ].join("\n");
    const parsedLines = parseManifestCsv(csv, { [USDT_BSC]: 18 });
    const envFields = {
      chainId: 56,
      hinkalContract: HINKAL_BSC,
      period: "2026-12",
      payerAddress: v2Wallet.address,
      root: buildTree(parsedLines).root,
      total: { [USDT_BSC]: 800000000000000000n },
      lineCount: 1,
      depositPlan: { [USDT_BSC]: 1000000000000000000n },
    };
    const envSig = await v2Wallet.signMessage(buildAuditMessage(envFields));
    const ts = 1797608350n;
    const privCommit = recomputeCommitmentPoseidon({
      amount: 800000000000000000n,
      token: USDT_BSC,
      recipientPrivateAddress: PRIVATE_ADDR,
      timeStamp: ts,
    });
    const bh = "0x" + "aa".repeat(32);
    const txHash = "0x" + "cc".repeat(32);
    const rpcRec = {
      tx: {
        hash: txHash,
        from: RELAY_ADDR,
        to: HINKAL_BSC,
        input: buildMockTransactCalldata({
          commitment: privCommit,
          nullifier: 777n,
          timeStamp: ts,
          relay: RELAY_ADDR,
          feeToken: USDT_BSC,
          flatFee: 20208000000000000n,
          variableRate: 0n,
          originalSender: RELAY_ADDR,
        }),
      },
      receipt: {
        status: "0x1",
        transactionHash: txHash,
        blockNumber: "0x100",
        blockHash: bh,
        logs: [
          { address: HINKAL_BSC, topics: [TOPIC_NULLIFIED], data: "0x" + (777n).toString(16), logIndex: "0x1" },
          { address: HINKAL_BSC, topics: [TOPIC_NEW_COMMITMENT], data: encodeNewCommitmentData(privCommit, 2n), logIndex: "0x2" },
        ],
      },
      blockHeader: { number: "0x100", hash: bh, receiptsRoot: "0x" + "dd".repeat(32), timestamp: "0x67000010" },
    };
    const miniBundle: AuditBundleV2 = {
      schema: AUDIT_BUNDLE_SCHEMA,
      chainId: 56,
      hinkalContract: HINKAL_BSC,
      tokenDecimals: { [USDT_BSC]: 18 },
      manifestCsv: csv,
      auditEnvelope: {
        fields: {
          ...envFields,
          total: { [USDT_BSC]: "800000000000000000" },
          depositPlan: { [USDT_BSC]: "1000000000000000000" },
        },
        signature: envSig,
      },
      rpcRecords: [rpcRec],
      auditorAttestation: {
        fields: {
          chainId: 56,
          hinkalContract: HINKAL_BSC,
          period: "2026-12",
          payerAddress: v2Wallet.address,
          auditorAddress: v2Wallet.address,
          reportHash: "0".repeat(64),
          bundleSha256: "0".repeat(64),
          fromBlock: 256,
          toBlock: 256,
          blockHashes: [bh],
          rootCheckOk: true,
          rootCheckBlock: 256,
          hinkalApiCalls: 0,
        },
        signature: "0x" + "00".repeat(65),
      },
    };
    const badChain = structuredClone(miniBundle);
    badChain.chainId = 97;
    const resBadChain = verifyAuditBundle(badChain);
    expect(resBadChain.tier1BrowserCrypto.ok).toBe(false);
    expect(resBadChain.tier1BrowserCrypto.problems.join(" ")).toContain("envelope chainId");

    const badHeader = structuredClone(miniBundle);
    badHeader.rpcRecords[0]!.blockHeader.number = "NOT_A_HEX";
    const resBadHeader = verifyAuditBundle(badHeader);
    expect(resBadHeader.tier1BrowserCrypto.ok).toBe(false);
    expect(resBadHeader.tier2ChainAnchors.problems.length).toBeGreaterThan(0);

    const resBadAtt = verifyAuditBundle(miniBundle);
    expect(resBadAtt.tier3ViewingKeyBoundary.status).toBe("ATTESTATION_INVALID");
    expect(resBadAtt.tier3ViewingKeyBoundary.rootCheckOk).toBeNull();
    expect(resBadAtt.tier3ViewingKeyBoundary.rootCheckBlock).toBeNull();
    expect(resBadAtt.tier3ViewingKeyBoundary.cliReportPresent).toBe(false);

    // 4. H2: verifyPaymentProof tracks payerBindingChecked strictly
    const { tree: tree8, slotByLineId: slots8 } = buildPaddedSlipTree([lineV2], "0x" + "88".repeat(32), 8);
    const fields8 = {
      chainId: 56,
      period: "2026-12",
      payerAddress: v2Wallet.address,
      root: tree8.root,
      paddedDepth: 8,
    };
    const sig8 = await v2Wallet.signMessage(buildSlipMessageV2(fields8));
    const proofBundle: PaymentProofBundleV2 = {
      schema: PAYMENT_PROOF_V2_SCHEMA,
      line: { ...lineV2, amountWei: lineV2.amount.toString() },
      proof: buildProof(tree8, slots8["L001"]!),
      slipFields: fields8,
      slipSignature: sig8,
      paymentEvidence: rpcRec,
      hinkalContract: HINKAL_BSC,
    };
    const unbound = verifyPaymentProof(proofBundle);
    expect(unbound.payerBindingChecked).toBe(false);
    expect(unbound.expectedPayerAddressProvided).toBe(false);
    expect(unbound.privacyDisclosures.join(" ")).not.toContain(v2Wallet.address);
    const boundOk = verifyPaymentProof(proofBundle, { expectedPayerAddress: v2Wallet.address });
    expect(boundOk.payerBindingChecked).toBe(true);
    expect(boundOk.expectedPayerAddressProvided).toBe(true);
    const boundWrong = verifyPaymentProof(proofBundle, { expectedPayerAddress: "0x" + "11".repeat(20) });
    expect(boundWrong.ok).toBe(false);
    expect(boundWrong.payerBindingChecked).toBe(false);
  });
});
