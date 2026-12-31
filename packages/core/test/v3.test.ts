import { describe, expect, it } from "vitest";
import { Wallet } from "ethers";
import {
  CORPORATE_DELEGATION_SCHEMA,
  HINKAL_BSC,
  OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT,
  USDT_BSC,
  auditDoubleSpendInvariants,
  buildCorporateDelegationMessage,
  compileDenominationSplitAndSchedule,
  detectLeakedSecretMaterial,
  evaluatePrivacyFirewall,
  exportSplitManifestCsv,
  guardHinkalMcpCall,
  parseCorporateDelegationJson,
  parseEnclaveDigestTxt,
  parseManifestCsv,
  proveLegacyProductSubstitutionDefense,
  verifyCorporateDelegation,
  verifyEnclaveAttestation,
  verifyLiveEnclaveAttestationResponse,
  type CorporateDelegationCert,
  type ParsedHinkalTx,
} from "../src/index.js";

const PRIVATE_ADDR_A =
  "0x04a8c3f19d7e62b0451c8a9d3e2f7b6041a9c8d7e6f5a4b3c2d1e0f9a8b7c6d5,1042819201,2938475610,4819203745,5920384711,0x7a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff0";
const PRIVATE_ADDR_B =
  "0x07c1e5b28f3a94d6028e1c4b7a9d3f5e61b2c3d4e5f60718293a4b5c6d7e8f90,2184930219,3847561920,5829103847,6910293847,0x9f8e7d6c5b4a39281706f5e4d3c2b1a0ffeeddccbbaa99887766554433221100";
const PUBLIC_ADDR_C = "0x020A191d34d12A676d0f911199887c9CBaB88491";

describe("H1a: Official Hinkal-API-Enclave Sigstore Offline Verifier (Pinned Fulcio CA P-384 + Rekor v1 P-256)", () => {
  it("verifies real 2026-12-30 Hinkal-API-Enclave production bundle across ALL 8 checks (incl. Fulcio CA P-384 & Rekor SET P-256)", () => {
    const parsedDigest = parseEnclaveDigestTxt(OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt);
    expect(parsedDigest.imageDigest).toBe(
      "sha256:a0d915f290b654c8de4ff5fe2b59db36082934254af68882464f8cb0143dd751",
    );
    expect(parsedDigest.gitCommitSha).toBe("9d83069b6f6ac86e405d2b9530dda2eb9ebf457d");
    expect(parsedDigest.fileSha256).toBe("a429fbe19aaa2ec05881d17779b221af1fdf77394b48be61b6fd17a3c9ccab47");

    const res = verifyEnclaveAttestation({
      digestTxt: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt,
      bundleJson: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson,
    });
    expect(res.ok).toBe(true);
    expect(res.format).toBe("cosign-rekor-bundle");
    expect(res.checks.digestTxtValid).toBe(true);
    expect(res.checks.payloadDigestMatched).toBe(true);
    expect(res.checks.ecdsaP256SignatureOk).toBe(true);
    expect(res.checks.fulcioCaSignatureOk).toBe(true);
    expect(res.checks.rekorSetSignatureOk).toBe(true);
    expect(res.checks.fulcioIdentityOk).toBe(true);
    expect(res.checks.commitShaMatched).toBe(true);
    expect(res.checks.rekorWindowOk).toBe(true);
    expect(res.workflowUri).toContain("enclave-api-attestation.yml@");
    expect(res.oidcIssuer).toBe("https://token.actions.githubusercontent.com");
    expect(res.rekorLogIndex).toBe(4629417938);
  });

  it("H1 & H2 regressions: rejects forged Rekor SET, forged cert, mismatched workflow, AND 4-byte negative DER length OOM payload", () => {
    // 1. Forged Rekor SignedEntryTimestamp (96 'A's) -> MUST FAIL rekorSetSignatureOk!
    const orig = JSON.parse(OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson) as {
      base64Signature: string;
      cert: string;
      rekorBundle: { SignedEntryTimestamp: string; Payload: Record<string, unknown> };
    };
    const forgedSet = structuredClone(orig);
    forgedSet.rekorBundle.SignedEntryTimestamp = "A".repeat(96);
    const rSet = verifyEnclaveAttestation({
      digestTxt: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt,
      bundleJson: JSON.stringify(forgedSet),
    });
    expect(rSet.ok).toBe(false);
    expect(rSet.checks.rekorSetSignatureOk).toBe(false);

    // 2. Tampered digest.txt & corrupted ECDSA leaf sig
    const rDigest = verifyEnclaveAttestation({
      digestTxt: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt.replace("a0d915f2", "deadbeef"),
      bundleJson: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson,
    });
    expect(rDigest.ok).toBe(false);
    expect(rDigest.checks.ecdsaP256SignatureOk).toBe(false);

    // 3. Mismatched workflow prefix (must NOT accept arbitrary Hinkal-Protocol/* repo)
    const rWf = verifyEnclaveAttestation({
      digestTxt: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt,
      bundleJson: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson,
      expectedWorkflowPrefix: "https://github.com/Hinkal-Protocol/other-repo/.github/workflows/other.yaml@",
    });
    expect(rWf.ok).toBe(false);
    expect(rWf.checks.fulcioIdentityOk).toBe(false);

    // 4. H2 OOM regression: 4-byte ASN.1 DER length 30 84 FF FF FF F8 (would overflow signed int32 to -8)
    const maliciousDer = Buffer.from([0x30, 0x84, 0xff, 0xff, 0xff, 0xf8, 0x02, 0x01, 0x01]);
    const maliciousPem = `-----BEGIN CERTIFICATE-----\n${maliciousDer.toString("base64")}\n-----END CERTIFICATE-----`;
    const oomBundle = {
      ...orig,
      cert: Buffer.from(maliciousPem, "utf8").toString("base64"),
    };
    const t0 = Date.now();
    const rOom = verifyEnclaveAttestation({
      digestTxt: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt,
      bundleJson: JSON.stringify(oomBundle),
    });
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(rOom.ok).toBe(false);
    expect(rOom.problems.join(" ")).toMatch(/invalid length|parse error/i);

    // 5. L5 regression: CRLF-modified digest.txt must be rejected (exact raw byte hashing)
    const rCrlf = verifyEnclaveAttestation({
      digestTxt: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt.replace(/\n/g, "\r\n"),
      bundleJson: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson,
    });
    expect(rCrlf.ok).toBe(false);
    expect(rCrlf.problems.join(" ")).toMatch(/LF line endings/i);
  });

  it("handles Sigstore v0.3 DSSE envelope bundles and enforces payloadType, subject, Fulcio CA, and Rekor SET", () => {
    const stmt = {
      _type: "https://in-toto.io/Statement/v1",
      subject: [{ name: "enclave-api", digest: { sha256: "0".repeat(64) } }],
      predicateType: "https://slsa.dev/provenance/v1",
    };
    const dsseBundle = {
      mediaType: "application/vnd.dev.sigstore.bundle+json;version=0.3",
      dsseEnvelope: {
        payloadType: "application/vnd.in-toto+json",
        payload: Buffer.from(JSON.stringify(stmt), "utf8").toString("base64"),
        signatures: [{ sig: "AAAA" }],
      },
      verificationMaterial: {},
    };
    const res = verifyEnclaveAttestation({
      digestTxt: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt,
      bundleJson: JSON.stringify(dsseBundle),
    });
    expect(res.format).toBe("sigstore-dsse-bundle");
    expect(res.ok).toBe(false);
    expect(res.checks.payloadDigestMatched).toBe(false);

    // N3 regression: transplanting a real valid Rekor SET from an unrelated entry MUST be rejected
    const realOrig = JSON.parse(OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson) as {
      cert: string;
      rekorBundle: { SignedEntryTimestamp: string; Payload: { body: string; integratedTime: number; logIndex: number; logID: string } };
    };
    const transplantedDsse = {
      mediaType: "application/vnd.dev.sigstore.bundle+json;version=0.3",
      dsseEnvelope: {
        payloadType: "application/vnd.in-toto+json",
        payload: Buffer.from(
          JSON.stringify({
            _type: "https://in-toto.io/Statement/v1",
            subject: [{ name: "enclave-api", digest: { sha256: "d4ed869efecb61c83424cb0c62fdd1d6b1ea07eec76f2c1cabf13f8b7f5071dd" } }],
          }),
          "utf8",
        ).toString("base64"),
        signatures: [{ sig: "AAAA" }],
      },
      verificationMaterial: {
        certificate: { rawBytes: realOrig.cert },
        tlogEntries: [
          {
            logIndex: String(realOrig.rekorBundle.Payload.logIndex),
            integratedTime: String(realOrig.rekorBundle.Payload.integratedTime),
            logId: { keyId: Buffer.from(realOrig.rekorBundle.Payload.logID, "hex").toString("base64") },
            canonicalizedBody: realOrig.rekorBundle.Payload.body,
            inclusionPromise: { signedEntryTimestamp: realOrig.rekorBundle.SignedEntryTimestamp },
          },
        ],
      },
    };
    const resTransplant = verifyEnclaveAttestation({
      digestTxt: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt,
      bundleJson: JSON.stringify(transplantedDsse),
    });
    expect(resTransplant.ok).toBe(false);
    expect(resTransplant.checks.rekorSetSignatureOk).toBe(false);
    expect(resTransplant.problems.join(" ")).toMatch(/canonicalizedBody is NOT bound/i);
  });
});

describe("H1b: Double-Spend Invariants & 2026-07 py = e * nk BN254 Explainer", () => {
  it("proves py = e * nk modular-inverse collision on legacy notes AND shows nk-bound commitment diverges", () => {
    const proof = proveLegacyProductSubstitutionDefense({
      amount: 800_000_000_000_000_000n,
      token: USDT_BSC,
      timeStamp: 1797608350n,
      e: 9876543210123456789n,
      nk: 1234567890987654321n,
      k: 7n,
    });
    expect(proof.productCollision).toBe(true);
    expect(proof.legacyCommitmentsCollide).toBe(true);
    expect(proof.nullifiersDiffer).toBe(true);
    expect(proof.nkBoundBlocksSubstitution).toBe(true);
  });

  it("auditDoubleSpendInvariants catches duplicate nullifiers & fresh-period deficit, and avoids false positive when freshPeriodWallet=false", () => {
    const mkTx = (txHash: string, nullified: bigint[], calldataNulls: bigint[]): ParsedHinkalTx => ({
      txHash,
      blockNumber: 100,
      success: true,
      from: PUBLIC_ADDR_C,
      to: HINKAL_BSC,
      toHinkal: true,
      kind: "transact",
      circom: {
        tokens: [USDT_BSC],
        amountChanges: [0n],
        inputNullifiers: calldataNulls,
        outputs: [],
        timeStamp: 1n,
        relay: PUBLIC_ADDR_C,
        feeToken: USDT_BSC,
        flatFee: 0n,
        variableRate: 0n,
        onChainCreation: [false],
        originalSender: PUBLIC_ADDR_C,
        dimensions: { tokenNumber: 1, nullifierAmount: 1, outputAmount: 0 },
      },
      transfers: [],
      payouts: [],
      relayerFees: [],
      depositsIn: [],
      nullified,
      newCommitments: [],
      problems: [],
    });

    const replay = auditDoubleSpendInvariants({
      txs: [mkTx("0x1", [111n], [111n]), mkTx("0x2", [111n], [111n])],
    });
    expect(replay.ok).toBe(false);
    expect(replay.problems.join(" ")).toContain("DOUBLE_SPEND_NULLIFIER_REPLAY");

    const deficitFresh = auditDoubleSpendInvariants({
      txs: [mkTx("0x1", [111n], [111n])],
      observedTotals: [
        { token: USDT_BSC, depositsIn: 100n, linePaid: 120n, relayerFees: 1n, refundsToPayer: 0n, unlistedPublicPayouts: 0n },
      ],
      freshPeriodWallet: true,
    });
    expect(deficitFresh.ok).toBe(false);
    expect(deficitFresh.problems.join(" ")).toContain("OUTFLOW_EXCEEDS_PERIOD_DEPOSITS");

    // M2 fix: wallet with prior opening balance does NOT false-positive when freshPeriodWallet=false
    const withOpening = auditDoubleSpendInvariants({
      txs: [mkTx("0x1", [111n], [111n])],
      observedTotals: [
        { token: USDT_BSC, depositsIn: 100n, linePaid: 120n, relayerFees: 1n, refundsToPayer: 0n, unlistedPublicPayouts: 0n },
      ],
      freshPeriodWallet: false,
    });
    expect(withOpening.ok).toBe(true);
  });
});

describe("H2: Anti-25 bps flatFee Denomination Splitter & Randomized Scheduler (Honest Bounds + L1/M5 Fixes)", () => {
  it("conserves exact wei, enforces maxLegsPerLine strictly, uses CSPRNG by default, and downgrades FEE_REVEALS_AMOUNT only to MEDIUM for >=2 private payees", () => {
    const csv = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,PAY-01,Core Eng,private,"${PRIVATE_ADDR_A}",${USDT_BSC},12000,sprint,0x${"11".repeat(32)}`,
      `2,PAY-02,Security,private,"${PRIVATE_ADDR_B}",${USDT_BSC},2890,audit,0x${"22".repeat(32)}`,
    ].join("\n");
    const lines = parseManifestCsv(csv, { [USDT_BSC]: 18 });
    const res = compileDenominationSplitAndSchedule({
      lines,
      windowPreset: "24h",
      decimals: 18,
      feeBps: 25,
      maxLegsPerLine: 10,
    });

    // M5 fix: CSPRNG used by default when seed omitted
    expect(res.usedPrivateRandomSeed).toBe(true);

    // L1 fix: strictly <= maxLegsPerLine (10) AND exact wei conservation!
    for (const lb of res.lineBreakdowns) {
      expect(lb.legCount).toBeLessThanOrEqual(10);
      expect(lb.bucketAmountsWei.reduce((a, b) => a + b, 0n)).toBe(lb.originalAmountWei);
    }

    // H4 fix: Firewall downgrades FEE_REVEALS_AMOUNT to MEDIUM (never LOW) when >=2 private payees split, and keeps HIGH for 1 payee
    const fwTwo = evaluatePrivacyFirewall({
      lines,
      depositAmount: 20000n * 10n ** 18n,
      estimatedFees: res.metrics.feesAfterWei,
      feeBps: 25,
      publicRefundToPayer: false,
      publicTreasuryFunding: false,
      depositToFirstSpendMinutes: 1440,
      spreadMinutes: 1440,
      reusedPayerAddress: false,
      unspentUtxoCount: 1,
      denominationSplitApplied: true,
    });
    expect(fwTwo.findings.find((f) => f.code === "FEE_REVEALS_AMOUNT")?.severity).toBe("MEDIUM");

    const fwOne = evaluatePrivacyFirewall({
      lines: [lines[0]!],
      depositAmount: 15000n * 10n ** 18n,
      estimatedFees: res.metrics.feesAfterWei,
      feeBps: 25,
      publicRefundToPayer: false,
      publicTreasuryFunding: false,
      depositToFirstSpendMinutes: 1440,
      spreadMinutes: 1440,
      reusedPayerAddress: false,
      unspentUtxoCount: 1,
      denominationSplitApplied: true,
    });
    expect(fwOne.findings.find((f) => f.code === "FEE_REVEALS_AMOUNT")?.severity).toBe("HIGH");
  });

  it("spreads 15m window smoothly without bunching trailing legs at minute 15 (L1 fix) and warns on single private payee", () => {
    const csv = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,L001,Solo,private,"${PRIVATE_ADDR_A}",${USDT_BSC},1850,demo,0x${"aa".repeat(32)}`,
    ].join("\n");
    const lines = parseManifestCsv(csv, { [USDT_BSC]: 18 });
    const res = compileDenominationSplitAndSchedule({ lines, windowPreset: "15m", seed: "fixed-test-seed" });
    expect(res.metrics.multiPayeeMixingAchieved).toBe(false);
    expect(res.warnings.join(" ")).toMatch(/Single private payee/i);
    // Offsets should progress monotonically and not all pile on 15
    const distinctOffsets = new Set(res.legs.map((l) => l.offsetMinutes));
    expect(distinctOffsets.size).toBeGreaterThanOrEqual(3);
  });
});

describe("H3a: Corporate Legal Entity EIP-191 Delegation Certificate (M1 & L2 Fixes)", () => {
  it("enforces wall-clock expiry by default, checks token, flags unbound self-signed certs, and handles malformed {} cleanly", async () => {
    const treasury = new Wallet("0x" + "71".repeat(32));
    const ephemeralPayer = new Wallet("0x" + "72".repeat(32));
    const fields = {
      chainId: 56,
      hinkalContract: HINKAL_BSC,
      entityId: "acme-protocol-dao",
      legalName: "Acme Protocol Foundation",
      treasuryAddress: treasury.address,
      period: "2026-12-18-mainnet-proof",
      ephemeralPayerAddress: ephemeralPayer.address,
      token: USDT_BSC,
      maxBudgetWei: "5000000000000000000",
      issuedAt: 1797600000,
      expiresAt: 1798204800,
      nonce: "0x" + "ab".repeat(32),
    };
    const sig = await treasury.signMessage(buildCorporateDelegationMessage(fields));
    const cert: CorporateDelegationCert = { schema: CORPORATE_DELEGATION_SCHEMA, fields, signature: sig };

    const ok = verifyCorporateDelegation({
      cert: parseCorporateDelegationJson(JSON.stringify(cert)),
      expectedPayerAddress: ephemeralPayer.address,
      expectedTreasuryAddress: treasury.address,
      expectedPeriod: "2026-12-18-mainnet-proof",
      expectedChainId: 56,
      expectedHinkalContract: HINKAL_BSC,
      expectedToken: USDT_BSC,
      requiredBudgetWei: 2_000_000_000_000_000_000n,
      atTimestampSec: 1797608350,
    });
    expect(ok.ok).toBe(true);
    expect(ok.trustedTreasuryBound).toBe(true);

    // M1 fix: 1970 expired cert rejected even when atTimestampSec is omitted!
    const oldFields = { ...fields, issuedAt: 100, expiresAt: 200 };
    const oldCert: CorporateDelegationCert = {
      schema: CORPORATE_DELEGATION_SCHEMA,
      fields: oldFields,
      signature: await treasury.signMessage(buildCorporateDelegationMessage(oldFields)),
    };
    const expired = verifyCorporateDelegation({ cert: oldCert });
    expect(expired.ok).toBe(false);
    expect(expired.withinValidityWindow).toBe(false);

    // M1 fix: unbound self-signed cert reports trustedTreasuryBound: false
    const unbound = verifyCorporateDelegation({ cert, atTimestampSec: 1797608350 });
    expect(unbound.trustedTreasuryBound).toBe(false);

    // M1 fix: wrong token rejected
    const badTok = verifyCorporateDelegation({
      cert,
      expectedToken: "0x0000000000000000000000000000000000001234",
      atTimestampSec: 1797608350,
    });
    expect(badTok.ok).toBe(false);

    // L2 fix: malformed `{}` returns structured error instead of throwing TypeError
    const malformed = verifyCorporateDelegation({ cert: {} as CorporateDelegationCert });
    expect(malformed.ok).toBe(false);
    expect(malformed.problems[0]).toMatch(/malformed/i);
  });
});

describe("H3b: Zero-Key @hinkal/mcp@0.0.8 Policy Guard (H3 Ticket Binding & M3 Secret/BIP-39 Scanner)", () => {
  const basePolicy = {
    chainId: 56,
    allowedTokens: [USDT_BSC],
    perCallMaxWei: 5000n * 10n ** 18n,
    dailyLimitWei: 10000n * 10n ** 18n,
    dailySpentWei: 0n,
    unspentUtxoCount: 2,
    feeBps: 25,
    baseFlatFeeWei: 20_208_000_000_000_000n,
    depositToFirstSpendMinutes: 600,
    decimals: 18,
    windowPreset: "24h" as const,
    requireStandardDenomination: true,
  };

  it("M3 & N2 fix: blocks pk/sk, 64-hex in memo/salt/hash, array/split-field/long-prefix BIP-39 mnemonics — AND never false-positives on normal 12-word English memo", () => {
    const validMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const words = validMnemonic.split(" ");
    expect(detectLeakedSecretMaterial({ pk: "0x" + "11".repeat(32) }).length).toBeGreaterThan(0);
    expect(detectLeakedSecretMaterial({ salt: "0x" + "22".repeat(32) }).length).toBeGreaterThan(0);
    expect(detectLeakedSecretMaterial({ hash: "0x" + "33".repeat(32) }).length).toBeGreaterThan(0);
    expect(detectLeakedSecretMaterial("pay to " + "a".repeat(64), "memo").length).toBeGreaterThan(0);
    expect(detectLeakedSecretMaterial(`backup: ${validMnemonic}`, "memo").length).toBeGreaterThan(0);
    expect(detectLeakedSecretMaterial(validMnemonic.replace(/ /g, ","), "memo").length).toBeGreaterThan(0);
    // N2 regressions: array-split, two-field split, >4096-word prefix, AND rawParams.recipient / bare top-level recipient 64-hex key hiding
    expect(detectLeakedSecretMaterial({ words }).length).toBeGreaterThan(0);
    expect(detectLeakedSecretMaterial({ partA: words.slice(0, 6).join(" "), partB: words.slice(6).join(" ") }).length).toBeGreaterThan(0);
    const longPrefix = Array.from({ length: 4200 }, (_, i) => `filler${i}x`).join(" ");
    expect(detectLeakedSecretMaterial(`${longPrefix} ${validMnemonic}`, "memo").length).toBeGreaterThan(0);
    expect(detectLeakedSecretMaterial({ recipient: "0x" + "44".repeat(32) }, "rawParams").length).toBeGreaterThan(0);
    expect(detectLeakedSecretMaterial("0x" + "55".repeat(32), "recipient").length).toBeGreaterThan(0);
    expect(detectLeakedSecretMaterial(PRIVATE_ADDR_A, "recipient")).toEqual([]);

    // Normal 12-word English payroll memo MUST NOT be falsely blocked!
    const normalMemo = "please pay the contractor for the december sprint work and bonus thanks";
    expect(detectLeakedSecretMaterial(normalMemo, "memo")).toEqual([]);
  });

  it("H3 & N1 fix: approvalTicketSha256 binds recipient, memo, extraParams, decimals, policy, nonce, TTL and declares UNAUTHENTICATED_INTEGRITY_DIGEST", () => {
    const t1 = guardHinkalMcpCall({
      targetTool: "withdraw",
      chainId: 56,
      token: USDT_BSC,
      amountWei: (1000n * 10n ** 18n).toString(),
      recipient: "0x1111111111111111111111111111111111111111",
      memo: "december invoice",
      rawParams: { note: "v1" },
      ticketNonce: "0x" + "aa".repeat(16),
      nowSec: 1797608350,
      policy: basePolicy,
    });
    const t2 = guardHinkalMcpCall({
      targetTool: "withdraw",
      chainId: 56,
      token: USDT_BSC,
      amountWei: (1000n * 10n ** 18n).toString(),
      recipient: "0x2222222222222222222222222222222222222222",
      memo: "december invoice",
      rawParams: { note: "v1" },
      ticketNonce: "0x" + "aa".repeat(16),
      nowSec: 1797608350,
      policy: basePolicy,
    });
    const t3 = guardHinkalMcpCall({
      targetTool: "withdraw",
      chainId: 56,
      token: USDT_BSC,
      amountWei: (1000n * 10n ** 18n).toString(),
      recipient: "0x1111111111111111111111111111111111111111",
      memo: "december invoice",
      rawParams: { note: "v2" },
      ticketNonce: "0x" + "aa".repeat(16),
      nowSec: 1797608350,
      policy: basePolicy,
    });
    expect(t1.decision).toBe("ALLOW_WITH_HUMAN_SIGN");
    expect(t2.decision).toBe("ALLOW_WITH_HUMAN_SIGN");
    expect(t1.ticketAuthentication).toBe("UNAUTHENTICATED_INTEGRITY_DIGEST");
    expect(t1.approvalTicketSha256).not.toBe(t2.approvalTicketSha256);
    expect(t1.approvalTicketSha256).not.toBe(t3.approvalTicketSha256);
    expect(t1.approvalTicketBinding?.expiresAtSec).toBe(1797608350 + 900);
    expect(t1.approvalTicketBinding?.tokenDecimals).toBe(18);
  });

  it("flags 25 bps flatFee inversion on non-standard private_send and blocks >6 UTXOs & cap overruns", () => {
    const split = guardHinkalMcpCall({
      targetTool: "private_send",
      chainId: 56,
      token: USDT_BSC,
      amountWei: (1347n * 10n ** 18n).toString(),
      recipient: PRIVATE_ADDR_A,
      policy: basePolicy,
    });
    expect(split.decision).toBe("SPLIT_RECOMMENDED");
    expect(split.findings.some((f) => f.code === "FLAT_FEE_INVERSION_RISK")).toBe(true);

    const blocked = guardHinkalMcpCall({
      targetTool: "withdraw",
      chainId: 1,
      token: USDT_BSC,
      amountWei: (6000n * 10n ** 18n).toString(),
      recipient: PUBLIC_ADDR_C,
      policy: { ...basePolicy, unspentUtxoCount: 8, dailySpentWei: 5000n * 10n ** 18n },
    });
    expect(blocked.decision).toBe("BLOCKED");
    expect(blocked.findings.map((f) => f.code)).toContain("PER_CALL_CAP_EXCEEDED");
    expect(blocked.findings.map((f) => f.code)).toContain("DAILY_CAP_EXCEEDED");
    expect(blocked.findings.map((f) => f.code)).toContain("UTXO_LIMIT_EXCEEDED");
  });

  it("supports Hinkal Private Routing (deposit_and_withdraw / private_routing) with EVM recipient validation and zero-UTXO-cap exemption", () => {
    const ok = guardHinkalMcpCall({
      targetTool: "deposit_and_withdraw",
      chainId: 56,
      token: USDT_BSC,
      amountWei: (1000n * 10n ** 18n).toString(),
      recipient: PUBLIC_ADDR_C,
      policy: { ...basePolicy, unspentUtxoCount: 8 },
    });
    expect(ok.decision).toBe("ALLOW_WITH_HUMAN_SIGN");
    expect(ok.approvalTicketSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(ok.findings.some((f) => f.code === "UTXO_LIMIT_EXCEEDED")).toBe(false);

    const badRecipient = guardHinkalMcpCall({
      targetTool: "private_routing",
      chainId: 56,
      token: USDT_BSC,
      amountWei: (100n * 10n ** 18n).toString(),
      recipient: "not-an-evm-address",
      policy: basePolicy,
    });
    expect(badRecipient.decision).toBe("BLOCKED");
    expect(badRecipient.findings.some((f) => f.code === "INVALID_RECIPIENT")).toBe(true);
  });
});

describe("v6 Layer 4 Live GCP AMD SEV JWT Verification & Split-Manifest parentLineId Closure", () => {
  const realAtt20261230 = {
    jwt: "eyJhbGciOiJSUzI1NiIsImtpZCI6ImM2OTE2MjFlMjMzNWE5NDZiYTllNmYwYjE2ODk4ZjhkMGY4NTlhZWMiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiItLS0tLUJFR0lOIFBVQkxJQyBLRVktLS0tLVxuTUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFc1ZNK1BxalZ4TWRRN1hyNytMU3BJNEpnbzF1VVxuZFUwNEhCVDErZkFTUzlCRzl6TzlKWWZqSm5FVmxXeVMxTnU2eHpuQWtpUlFxNHdZVi83Wk8vdURDZz09XG4tLS0tLUVORCBQVUJMSUMgS0VZLS0tLS1cbiIsImV4cCI6MTc5ODYxNTY2OSwiaWF0IjoxNzk4NjEyMDY5LCJpc3MiOiJodHRwczovL2NvbmZpZGVudGlhbGNvbXB1dGluZy5nb29nbGVhcGlzLmNvbSIsIm5iZiI6MTc5ODYxMjA2OSwic3ViIjoiaHR0cHM6Ly93d3cuZ29vZ2xlYXBpcy5jb20vY29tcHV0ZS92MS9wcm9qZWN0cy9oZW5jbGF2ZS1wcm9qZWN0L3pvbmVzL3VzLWNlbnRyYWwxLWIvaW5zdGFuY2VzL3Byb2QtZW5jbGF2ZS1hcGktbDR0ciIsImVhdF9ub25jZSI6InZlaWxyb2xsLWNoZWNrLTIwMjYxMjMwIiwiZWF0X3Byb2ZpbGUiOiJodHRwczovL2Nsb3VkLmdvb2dsZS5jb20vY29uZmlkZW50aWFsLWNvbXB1dGluZy9jb25maWRlbnRpYWwtc3BhY2UvZG9jcy9yZWZlcmVuY2UvdG9rZW4tY2xhaW1zIiwic2VjYm9vdCI6dHJ1ZSwib2VtaWQiOjExMTI5LCJod21vZGVsIjoiR0NQX0FNRF9TRVYiLCJzd25hbWUiOiJDT05GSURFTlRJQUxfU1BBQ0UiLCJzd3ZlcnNpb24iOlsiMjYxMjAwIl0sImRiZ3N0YXQiOiJkaXNhYmxlZC1zaW5jZS1ib290Iiwic3VibW9kcyI6eyJjb25maWRlbnRpYWxfc3BhY2UiOnsic3VwcG9ydF9hdHRyaWJ1dGVzIjpbIkxBVEVTVCIsIlNUQUJMRSIsIlVTQUJMRSJdLCJtb25pdG9yaW5nX2VuYWJsZWQiOnsibWVtb3J5IjpmYWxzZX19LCJjb250YWluZXIiOnsiaW1hZ2VfcmVmZXJlbmNlIjoidXMtY2VudHJhbDEtZG9ja2VyLnBrZy5kZXYvaGVuY2xhdmUtcHJvamVjdC9lbmNsYXZlLWFwaS1wcm9kdWN0aW9uL2VuY2xhdmUtYXBpQHNoYTI1NjphMGQ5MTVmMjkwYjY1NGM4ZGU0ZmY1ZmUyYjU5ZGIzNjA4MjkzNDI1NGFmNjg4ODI0NjRmOGNiMDE0M2RkNzUxIiwiaW1hZ2VfZGlnZXN0Ijoic2hhMjU2OmEwZDkxNWYyOTBiNjU0YzhkZTRmZjVmZTJiNTlkYjM2MDgyOTM0MjU0YWY2ODg4MjQ2NGY4Y2IwMTQzZGQ3NTEiLCJyZXN0YXJ0X3BvbGljeSI6Ik5ldmVyIiwiaW1hZ2VfaWQiOiJzaGEyNTY6YjQ3Y2JmMjEzM2E0MzRhY2Q0MmVjNTAxZDJiMTgyMDAyMjVlNjM4ZDY0MTJhNjNhYWJjNGNhNzA2YjJhMmZmMCIsImVudiI6eyJDSVJDVUlUU19CVUNLRVRfTkFNRSI6ImhpbmthbC12ZXJpZmllcnMtdjQiLCJERVBMT1lNRU5UX01PREUiOiJwcm9kdWN0aW9uIiwiR0NQX1BST0pFQ1RfSUQiOiJoZW5jbGF2ZS1wcm9qZWN0IiwiR0NQX1JFR0lPTiI6InVzLWNlbnRyYWwxIiwiSE9TVE5BTUUiOiJwcm9kLWVuY2xhdmUtYXBpLWw0dHIiLCJLTVNfS0VZX05BTUUiOiJwcm9kLWVuY2xhdmUtYXBpLWtleS1zaGExIiwiS01TX0tFWV9SSU5HIjoicHJvZC1lbmNsYXZlLWFwaS1rZXlyaW5nIiwiS01TX0tFWV9WRVJTSU9OIjoiMSIsIk5PREVfT1BUSU9OUyI6Ii0tdXNlLW9wZW5zc2wtY2EiLCJOT0RFX1ZFUlNJT04iOiIyNC4yMi4xIiwiUEFUSCI6Ii91c3IvbG9jYWwvc2JpbjovdXNyL2xvY2FsL2JpbjovdXNyL3NiaW46L3Vzci9iaW46L3NiaW46L2JpbiIsIlBPUlQiOiI4MDAwIiwiV0lGX0FVRElFTkNFIjoiLy9pYW0uZ29vZ2xlYXBpcy5jb20vcHJvamVjdHMvNzM3MTM0MDY2MjkxL2xvY2F0aW9ucy9nbG9iYWwvd29ya2xvYWRJZGVudGl0eVBvb2xzL3Byb2QtZW5jbGF2ZS1hcGktcG9vbC9wcm92aWRlcnMvcHJvZC1lbmNsYXZlLWFwaS1jcy1wcm92aWRlciIsIllBUk5fVkVSU0lPTiI6IjEuMjIuMjIifSwiYXJncyI6WyIvZW50cnlwb2ludC5zaCJdLCJpbWFnZV9zaWduYXR1cmVzIjpbeyJrZXlfaWQiOiI1ZDMwNGI2MjE3NjNhYTkxY2U5ODU2MjE5ZTE4MDJhOWVlMzg3Yjc1NDkxMGJjNmI1YmYwYWU0MmJlZmMyYTg0Iiwic2lnbmF0dXJlIjoiTUVVQ0lRRDVYRzByMHRyMUg5Z2FvOWFPUitjL0lBVENoUzJjMUlpRktRcGZNSkEvNHdJZ0xmQ2dFZk5kRWt4dUxWSnEvK1hlRzdhdjl4U0s3bEFpTUl3YUNKZ0drakU9Iiwic2lnbmF0dXJlX2FsZ29yaXRobSI6IkVDRFNBX1AyNTZfU0hBMjU2In1dfSwiZ2NlIjp7InpvbmUiOiJ1cy1jZW50cmFsMS1iIiwicHJvamVjdF9pZCI6ImhlbmNsYXZlLXByb2plY3QiLCJwcm9qZWN0X251bWJlciI6IjczNzEzNDA2NjI5MSIsImluc3RhbmNlX25hbWUiOiJwcm9kLWVuY2xhdmUtYXBpLWw0dHIiLCJpbnN0YW5jZV9pZCI6Ijg2ODg4Nzk2OTc5NzAyMzE1MzcifX0sImdvb2dsZV9zZXJ2aWNlX2FjY291bnRzIjpbInByb2QtZW5jbGF2ZS1hcGktb3BlcmF0b3JAaGVuY2xhdmUtcHJvamVjdC5pYW0uZ3NlcnZpY2VhY2NvdW50LmNvbSIsInByb2QtZW5jbGF2ZS1hcGktc2FAaGVuY2xhdmUtcHJvamVjdC5pYW0uZ3NlcnZpY2VhY2NvdW50LmNvbSJdfQ.KcO0NxE_4P38QX4I6YDM_461SRzK3z_n90QdvpPILqI8EwtdlKXcb1dXaLuG3-yZDvKp-Sfyyg2DQFEeYaaK37a9RVxTe4Fsoxzcp5nD3_ae75TZdkJFpB_lYu0yrGPjSvN7bwSePVZOR9rJ9QaxYyxvBY-Yc38XFQOsQpZMu3LGGtl_Iop9v7nCUYjudmla8VQ4X60hp7jdr0w5VrEMwqp0zC3UJgb9pfEE8r7_nSxSYcqjOe9qCYow0VtCAUXtQtMSuOJAH2apQ4_EJncPk-5uEZNMvAe6DbZHXbxYi0AGFUzZ6_8hS_ABdQ_jqn2vKd0M4-fdzZiuY8qr452fYA",
    imageDigest: "sha256:a0d915f290b654c8de4ff5fe2b59db36082934254af68882464f8cb0143dd751",
    nonce: "veilroll-check-20261230",
  };

  it("cryptographically verifies live 2026-12-30 GCP AMD SEV RS256 JWT via WebCrypto and cross-binds image_digest to Sigstore", async () => {
    const offline = verifyEnclaveAttestation({
      digestTxt: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt,
      bundleJson: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson,
    });
    expect(offline.ok).toBe(true);

    const live = await verifyLiveEnclaveAttestationResponse({
      payload: realAtt20261230,
      expectedNonce: "veilroll-check-20261230",
      expectedSigstoreImageDigest: offline.imageDigest!,
      nowSec: 1798612100,
    });
    expect(live.ok).toBe(true);
    expect(live.rs256Status).toBe("VERIFIED_WEBCRYPTO");
    expect(live.hwmodel).toBe("GCP_AMD_SEV");
    expect(live.checks.rs256SignatureOk).toBe(true);
    expect(live.checks.nonceMatched).toBe(true);
    expect(live.checks.imageDigestMatchedSigstore).toBe(true);

    // Nonce mismatch must fail closed
    const badNonce = await verifyLiveEnclaveAttestationResponse({
      payload: realAtt20261230,
      expectedNonce: "different-nonce",
      expectedSigstoreImageDigest: offline.imageDigest!,
      nowSec: 1798612100,
    });
    expect(badNonce.ok).toBe(false);
    expect(badNonce.checks.nonceMatched).toBe(false);

    // Sigstore digest mismatch must fail closed
    const badDigest = await verifyLiveEnclaveAttestationResponse({
      payload: realAtt20261230,
      expectedNonce: "veilroll-check-20261230",
      expectedSigstoreImageDigest: "sha256:" + "0".repeat(64),
      nowSec: 1798612100,
    });
    expect(badDigest.ok).toBe(false);
    expect(badDigest.checks.imageDigestMatchedSigstore).toBe(false);

    // JWT aud <-> verificationPublicKey binding check + rotatedFromPinnedSnapshot flag
    const realPubPem =
      "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsVM+PqjVxMdQ7Xr7+LSpI4Jgo1uU\ndU04HBT1+fASS9BG9zO9JYfjJnEVlWyS1Nu6xznAkiRQq4wYV/7ZO/uDCg==\n-----END PUBLIC KEY-----";
    const boundOk = await verifyLiveEnclaveAttestationResponse({
      payload: { ...realAtt20261230, verificationPublicKey: realPubPem },
      expectedNonce: "veilroll-check-20261230",
      expectedSigstoreImageDigest: offline.imageDigest!,
      pinnedSnapshotImageDigest: "sha256:" + "1".repeat(64),
      nowSec: 1798612100,
    });
    expect(boundOk.ok).toBe(true);
    expect(boundOk.checks.verificationKeyBoundToAud).toBe(true);
    expect(boundOk.rotatedFromPinnedSnapshot).toBe(true);

    const boundMismatch = await verifyLiveEnclaveAttestationResponse({
      payload: { ...realAtt20261230, verificationPublicKey: "-----BEGIN PUBLIC KEY-----\nWRONG\n-----END PUBLIC KEY-----" },
      expectedNonce: "veilroll-check-20261230",
      expectedSigstoreImageDigest: offline.imageDigest!,
      nowSec: 1798612100,
    });
    expect(boundMismatch.ok).toBe(false);
    expect(boundMismatch.checks.verificationKeyBoundToAud).toBe(false);
  });

  it("closes scheduler -> exportSplitManifestCsv -> parseManifestCsv parentLineId round-trip while still rejecting unlinked duplicate addresses", () => {
    const csv = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,L1,Alice,private,"${PRIVATE_ADDR_A}",${USDT_BSC},1347,dec-salary,0x${"11".repeat(32)}`,
      `2,L2,Bob,private,"${PRIVATE_ADDR_B}",${USDT_BSC},2890,dec-salary,0x${"22".repeat(32)}`,
    ].join("\n");
    const origLines = parseManifestCsv(csv, { [USDT_BSC]: 18 });
    const sched = compileDenominationSplitAndSchedule({ lines: origLines, windowPreset: "24h", seed: "test-split" });
    const exported = exportSplitManifestCsv(sched, origLines, { saltSeed: "salt-seed-1" });

    // Round-trip through strict RFC 4180 parseManifestCsv
    const parsedLegs = parseManifestCsv(exported.csv, { [USDT_BSC]: 18 });
    expect(parsedLegs.length).toBe(sched.compiledLegCount);
    expect(parsedLegs.every((l) => l.parentLineId === "L1" || l.parentLineId === "L2")).toBe(true);

    const sumL1 = parsedLegs.filter((l) => l.parentLineId === "L1").reduce((s, l) => s + l.amount, 0n);
    const sumL2 = parsedLegs.filter((l) => l.parentLineId === "L2").reduce((s, l) => s + l.amount, 0n);
    expect(sumL1).toBe(1347n * 10n ** 18n);
    expect(sumL2).toBe(2890n * 10n ** 18n);

    // Reject forged cross-parent address reuse (different parentLineIds sharing same address)
    const badCrossParent = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,L1-S1,Alice,private,"${PRIVATE_ADDR_A}",${USDT_BSC},500,[parent:L1] leg,0x${"a1".repeat(32)}`,
      `2,L2-S1,Bob,private,"${PRIVATE_ADDR_A}",${USDT_BSC},500,[parent:L2] leg,0x${"a2".repeat(32)}`,
    ].join("\n");
    expect(() => parseManifestCsv(badCrossParent, { [USDT_BSC]: 18 })).toThrow(/duplicate address/);
  });
});
