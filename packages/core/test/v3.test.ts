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
  guardHinkalMcpCall,
  parseCorporateDelegationJson,
  parseEnclaveDigestTxt,
  parseManifestCsv,
  proveLegacyProductSubstitutionDefense,
  verifyCorporateDelegation,
  verifyEnclaveAttestation,
  type CorporateDelegationCert,
  type ParsedHinkalTx,
} from "../src/index.js";

const PRIVATE_ADDR_A =
  "0x04a8c3f19d7e62b0451c8a9d3e2f7b6041a9c8d7e6f5a4b3c2d1e0f9a8b7c6d5,1042819201,2938475610,4819203745,5920384711,0x7a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff0";
const PRIVATE_ADDR_B =
  "0x07c1e5b28f3a94d6028e1c4b7a9d3f5e61b2c3d4e5f60718293a4b5c6d7e8f90,2184930219,3847561920,5829103847,6910293847,0x9f8e7d6c5b4a39281706f5e4d3c2b1a0ffeeddccbbaa99887766554433221100";
const PUBLIC_ADDR_C = "0x020A191d34d12A676d0f911199887c9CBaB88491";

describe("H1a: Official Hinkal-API-Enclave Sigstore Offline Verifier (Pinned Fulcio CA P-384 + Rekor v1 P-256)", () => {
  it("verifies real 2026-12-21 Hinkal-API-Enclave production bundle across ALL 8 checks (incl. Fulcio CA P-384 & Rekor SET P-256)", () => {
    const parsedDigest = parseEnclaveDigestTxt(OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt);
    expect(parsedDigest.imageDigest).toBe(
      "sha256:d4ed869efecb61c83424cb0c62fdd1d6b1ea07eec76f2c1cabf13f8b7f5071dd",
    );
    expect(parsedDigest.gitCommitSha).toBe("5f83578d1651ca586882b5f3dd59c872ade8b185");
    expect(parsedDigest.fileSha256).toBe("424134d578b6e3912345a580f3a68d0bb88aba4aa1d46a19e053a593c366801b");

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
    expect(res.workflowUri).toContain("enclaveApiGcp.yaml@");
    expect(res.oidcIssuer).toBe("https://token.actions.githubusercontent.com");
    expect(res.rekorLogIndex).toBe(4439421211);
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
      digestTxt: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt.replace("d4ed869e", "deadbeef"),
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
