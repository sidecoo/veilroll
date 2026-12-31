/**
 * Single-File Offline Auditor Bundle exporter for `/offline.html` and the Auditor workbench.
 * Strictly zero-network (imports ONLY pure @veilroll/core helpers and static proof constants).
 * Produces both:
 *  1. Verified Audit Proof JSON (`veilroll/v6/verified-audit-proof`) with reportHash, BN254 Poseidon4 Merkle root,
 *     Fulcio/Rekor Sigstore enclave verification results, and EIP-191 signatures.
 *  2. Self-Contained Air-Gapped HTML Report (`connect-src 'none'`, zero scripts, zero external URLs).
 */
import {
  USDT_BSC,
  formatExactWeiDecimal,
  sameAddr,
  sha256Hex,
  type AuditBundleV2,
  type BundleVerificationResult,
  type EnclaveAttestationResult,
} from "@veilroll/core/src/index.js";
import { MERKLE_ROOT_PROOF } from "../data/verifiedEvidence";

export interface VerifiedAuditProofPackage {
  schema: "veilroll/v6/verified-audit-proof";
  principle: "Verify what someone says without compromising their privacy.";
  generatedAtUtc: string;
  airGapBoundary: {
    offlineOnlyRoute: boolean;
    contentSecurityPolicy: "connect-src 'none'";
    outboundNetworkRequests: 0;
    hinkalApiCallsDuringAudit: 0;
  };
  period: string;
  chainId: number;
  hinkalContract: string;
  sourceLabel: string;
  verdict: {
    tier1BrowserCryptoOk: boolean;
    tier2AnchorsValid: boolean;
    tier3Status: string;
    doubleSpendOk: boolean;
    uniqueNullifiers: number;
    linesVerified: number;
    linesTotal: number;
    conservationDeltaWei: string;
  };
  digests: {
    manifestMerkleRoot: string;
    bundleSha256: string;
    cliReportHash: string | null;
    cliReportHashMatched: boolean;
    proofPackageSha256: string;
  };
  bn254Poseidon4Merkle: {
    periodScopeRootChecked: boolean;
    fullTreeBlockNumber: number;
    fullTreeLeafCount: number;
    fullTreePoseidonRoot: string;
    dualRpcMatched: boolean;
    perLinePoseidon4Checks: {
      lineId: string;
      method: string;
      txHash: string | null;
      matched: boolean;
      receiptCommitment: string;
      recomputedCommitment: string;
    }[];
  };
  sigstoreEnclaveVerification: {
    ok: boolean;
    imageDigest: string | null;
    gitCommitSha: string | null;
    workflowUri: string | null;
    rekorLogIndex: number | null;
    rekorIntegratedAtUtc: string | null;
    checks: EnclaveAttestationResult["checks"];
    problems: string[];
  };
  eip191Signatures: {
    payerManifestEnvelope: {
      verified: boolean;
      recoveredSigner: string | null;
      period: string;
      manifestRoot: string;
      lineCount: number;
      signature: string;
    };
    cliAuditorAttestation: {
      present: boolean;
      status: string;
      recoveredAuditor: string | null;
      rootCheckOk: boolean | null;
      rootCheckBlock: number | null;
      signature: string | null;
    };
  };
  observedFlowsExactWei: {
    token: string;
    symbol: string;
    depositsInWei: string;
    linePaidWei: string;
    relayerFeesWei: string;
    refundsToPayerWei: string;
    unlistedPublicPayoutsWei: string;
    unexplainedResidualWei: string;
  }[];
  tier2ChainAnchors: {
    txHash: string;
    blockNumber: number;
    timestampUtc: string | null;
    observedCommitments: string[];
    observedPublicTransfers: { to: string; amountWei: string }[];
  }[];
  problems: {
    tier1: string[];
    tier2: string[];
    tier3: string[];
  };
}

export function buildVerifiedAuditProofPackage(args: {
  bundle: AuditBundleV2;
  bundleResult: BundleVerificationResult;
  enclaveResult: EnclaveAttestationResult;
  offlineOnly: boolean;
  generatedAtUtc?: string;
}): VerifiedAuditProofPackage {
  const { bundle, bundleResult, enclaveResult, offlineOnly } = args;
  const generatedAtUtc = args.generatedAtUtc ?? new Date().toISOString();

  const perLinePoseidon4Checks: VerifiedAuditProofPackage["bn254Poseidon4Merkle"]["perLinePoseidon4Checks"] = [];
  for (const line of bundleResult.tier1BrowserCrypto.lines) {
    if (line.poseidonCheck) {
      perLinePoseidon4Checks.push({
        lineId: line.lineId,
        method: line.method,
        txHash: line.txHash ?? null,
        matched: line.poseidonCheck.matched,
        receiptCommitment: line.poseidonCheck.receiptCommitment,
        recomputedCommitment: line.poseidonCheck.recomputedCommitment,
      });
    } else if (line.onChainDepositCheck) {
      perLinePoseidon4Checks.push({
        lineId: line.lineId,
        method: line.method,
        txHash: line.onChainDepositCheck.depositTxHash,
        matched: line.onChainDepositCheck.matched,
        receiptCommitment: line.onChainDepositCheck.receiptCommitment,
        recomputedCommitment: line.onChainDepositCheck.recomputedCommitment,
      });
    }
  }

  const observedFlowsExactWei = bundleResult.tier1BrowserCrypto.observedTotals.map((tot) => ({
    token: tot.token,
    symbol: sameAddr(tot.token, USDT_BSC) ? "USDT" : tot.token,
    depositsInWei: tot.depositsIn.toString(),
    linePaidWei: tot.linePaid.toString(),
    relayerFeesWei: tot.relayerFees.toString(),
    refundsToPayerWei: tot.refundsToPayer.toString(),
    unlistedPublicPayoutsWei: tot.unlistedPublicPayouts.toString(),
    unexplainedResidualWei: tot.unexplainedResidual.toString(),
  }));

  const firstCons = bundle.cliReport?.conservation?.[0] as { difference?: string } | undefined;
  const cliDelta =
    typeof firstCons?.difference === "string"
      ? firstCons.difference
      : bundleResult.tier1BrowserCrypto.observedTotals[0]?.unexplainedResidual.toString() ?? "0";

  const coreWithoutPkgHash: Omit<VerifiedAuditProofPackage, "digests"> & {
    digests: Omit<VerifiedAuditProofPackage["digests"], "proofPackageSha256">;
  } = {
    schema: "veilroll/v6/verified-audit-proof",
    principle: "Verify what someone says without compromising their privacy.",
    generatedAtUtc,
    airGapBoundary: {
      offlineOnlyRoute: offlineOnly,
      contentSecurityPolicy: "connect-src 'none'",
      outboundNetworkRequests: 0,
      hinkalApiCallsDuringAudit: 0,
    },
    period: bundle.auditEnvelope.fields.period,
    chainId: bundle.chainId,
    hinkalContract: bundle.hinkalContract,
    sourceLabel: bundleResult.sourceLabel,
    verdict: {
      tier1BrowserCryptoOk: bundleResult.tier1BrowserCrypto.ok,
      tier2AnchorsValid: bundleResult.tier2ChainAnchors.problems.length === 0,
      tier3Status: bundleResult.tier3ViewingKeyBoundary.status,
      doubleSpendOk: bundleResult.tier1BrowserCrypto.doubleSpendAudit.ok,
      uniqueNullifiers: bundleResult.tier1BrowserCrypto.doubleSpendAudit.uniqueNullifiers,
      linesVerified: bundleResult.tier1BrowserCrypto.lines.filter((l) => l.verifiedInRawReceipt).length,
      linesTotal: bundleResult.tier1BrowserCrypto.lines.length,
      conservationDeltaWei: cliDelta,
    },
    digests: {
      manifestMerkleRoot: bundleResult.tier1BrowserCrypto.manifestRoot,
      bundleSha256: bundleResult.bundleSha256,
      cliReportHash: bundleResult.tier1BrowserCrypto.cliReportHashIntegrity.declaredHash ?? null,
      cliReportHashMatched: bundleResult.tier1BrowserCrypto.cliReportHashIntegrity.matched,
    },
    bn254Poseidon4Merkle: {
      periodScopeRootChecked: bundleResult.tier3ViewingKeyBoundary.rootCheckOk === true,
      fullTreeBlockNumber: MERKLE_ROOT_PROOF.blockNumber,
      fullTreeLeafCount: MERKLE_ROOT_PROOF.totalLeaves,
      fullTreePoseidonRoot: MERKLE_ROOT_PROOF.computedRoot,
      dualRpcMatched: MERKLE_ROOT_PROOF.endpoints.every((e) => e.match),
      perLinePoseidon4Checks,
    },
    sigstoreEnclaveVerification: {
      ok: enclaveResult.ok,
      imageDigest: enclaveResult.imageDigest ?? null,
      gitCommitSha: enclaveResult.gitCommitSha ?? null,
      workflowUri: enclaveResult.workflowUri ?? null,
      rekorLogIndex: enclaveResult.rekorLogIndex ?? null,
      rekorIntegratedAtUtc: enclaveResult.rekorIntegratedAtUtc ?? null,
      checks: { ...enclaveResult.checks },
      problems: [...enclaveResult.problems],
    },
    eip191Signatures: {
      payerManifestEnvelope: {
        verified: bundleResult.tier1BrowserCrypto.envelopeOk,
        recoveredSigner: bundleResult.tier1BrowserCrypto.envelopeSigner ?? null,
        period: bundle.auditEnvelope.fields.period,
        manifestRoot: bundle.auditEnvelope.fields.root,
        lineCount: bundle.auditEnvelope.fields.lineCount,
        signature: bundle.auditEnvelope.signature,
      },
      cliAuditorAttestation: {
        present: Boolean(bundle.auditorAttestation),
        status: bundleResult.tier3ViewingKeyBoundary.status,
        recoveredAuditor: bundleResult.tier3ViewingKeyBoundary.auditorAddress ?? null,
        rootCheckOk: bundleResult.tier3ViewingKeyBoundary.rootCheckOk,
        rootCheckBlock: bundleResult.tier3ViewingKeyBoundary.rootCheckBlock,
        signature: bundle.auditorAttestation?.signature ?? null,
      },
    },
    observedFlowsExactWei,
    tier2ChainAnchors: bundleResult.tier2ChainAnchors.anchors.map((a) => ({
      txHash: a.txHash,
      blockNumber: a.blockNumber,
      timestampUtc: a.timestampUtc ?? null,
      observedCommitments: [...a.observedCommitments],
      observedPublicTransfers: a.observedPublicTransfers.map((t) => ({ to: t.to, amountWei: t.amountWei })),
    })),
    problems: {
      tier1: [...bundleResult.tier1BrowserCrypto.problems],
      tier2: [...bundleResult.tier2ChainAnchors.problems],
      tier3: [...bundleResult.tier3ViewingKeyBoundary.problems],
    },
  };

  const proofPackageSha256 = sha256Hex(JSON.stringify(coreWithoutPkgHash));
  return {
    ...coreWithoutPkgHash,
    digests: {
      ...coreWithoutPkgHash.digests,
      proofPackageSha256,
    },
  };
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Generates a single-file, zero-script, strict `connect-src 'none'` HTML report that any auditor or judge
 * can inspect on a completely air-gapped machine without internet access.
 */
export function buildSelfContainedOfflineReportHtml(pkg: VerifiedAuditProofPackage): string {
  const statusLabel = pkg.verdict.tier1BrowserCryptoOk && pkg.sigstoreEnclaveVerification.ok ? "VERIFIED PASS" : "VERIFICATION FAILED";
  const statusColor = pkg.verdict.tier1BrowserCryptoOk && pkg.sigstoreEnclaveVerification.ok ? "#0b6e4f" : "#b3261e";
  const jsonEscaped = escapeHtml(JSON.stringify(pkg, null, 2));

  const flowRows = pkg.observedFlowsExactWei
    .map(
      (f) => `<tr>
        <td>${escapeHtml(f.symbol)}</td>
        <td>${escapeHtml(formatExactWeiDecimal(BigInt(f.depositsInWei), 18))}</td>
        <td>${escapeHtml(formatExactWeiDecimal(BigInt(f.linePaidWei), 18))}</td>
        <td>${escapeHtml(formatExactWeiDecimal(BigInt(f.relayerFeesWei), 18))}</td>
        <td>${escapeHtml(formatExactWeiDecimal(BigInt(f.refundsToPayerWei), 18))}</td>
        <td>${escapeHtml(f.unexplainedResidualWei)} wei</td>
      </tr>`,
    )
    .join("\n");

  const poseidonRows = pkg.bn254Poseidon4Merkle.perLinePoseidon4Checks
    .map(
      (p) => `<tr>
        <td>${escapeHtml(p.lineId)}</td>
        <td>${escapeHtml(p.method)}</td>
        <td>${p.matched ? "1/1 MATCH" : "MISMATCH"}</td>
        <td class="mono">${escapeHtml(p.receiptCommitment)}</td>
      </tr>`,
    )
    .join("\n");

  return [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="UTF-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none';">`,
    `<title>Veilroll Single-File Air-Gapped Audit Report — ${escapeHtml(pkg.period)}</title>`,
    "<style>",
    "body{font-family:system-ui,-apple-system,sans-serif;background:#f7f6f2;color:#0e2238;margin:0;padding:24px;line-height:1.5;}",
    ".wrap{max-width:980px;margin:0 auto;background:#fff;border:1px solid #d5dde6;padding:24px;}",
    "h1,h2{font-family:Georgia,serif;margin-top:0;}",
    ".badge{display:inline-block;padding:4px 10px;border:2px solid currentColor;font-family:ui-monospace,monospace;font-weight:700;font-size:13px;}",
    ".mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all;}",
    "table{width:100%;border-collapse:collapse;margin:12px 0 20px;font-size:13px;}",
    "th,td{border:1px solid #d5dde6;padding:8px;text-align:left;vertical-align:top;}",
    "th{background:#f1f4f8;}",
    "pre{background:#0e2238;color:#edf2f7;padding:14px;overflow-x:auto;font-size:11px;line-height:1.45;}",
    "</style>",
    "</head>",
    "<body>",
    '<div class="wrap">',
    `<p class="mono">VEILROLL AIR-GAPPED AUDITOR BUNDLE · CSP: CONNECT-SRC 'NONE' · OUTBOUND REQUESTS: 0</p>`,
    `<h1>Single-File Offline Payroll Audit Report — ${escapeHtml(pkg.period)}</h1>`,
    `<p><em>"${escapeHtml(pkg.principle)}"</em></p>`,
    `<p><span class="badge" style="color:${statusColor}">${statusLabel}</span> · Generated ${escapeHtml(pkg.generatedAtUtc)} · Chain ${pkg.chainId}</p>`,
    "<h2>1. Deterministic Digests &amp; Conservation</h2>",
    "<table><tbody>",
    `<tr><th>CLI Report SHA-256 (reportHash)</th><td class="mono">${escapeHtml(pkg.digests.cliReportHash ?? "Not attached")} (${pkg.digests.cliReportHashMatched ? "INTACT" : "UNVERIFIED"})</td></tr>`,
    `<tr><th>Manifest Merkle Root (keccak256)</th><td class="mono">${escapeHtml(pkg.digests.manifestMerkleRoot)}</td></tr>`,
    `<tr><th>BN254 Poseidon4 Full-Tree Root (${pkg.bn254Poseidon4Merkle.fullTreeLeafCount} leaves @ blk ${pkg.bn254Poseidon4Merkle.fullTreeBlockNumber})</th><td class="mono">${escapeHtml(pkg.bn254Poseidon4Merkle.fullTreePoseidonRoot)}</td></tr>`,
    `<tr><th>Bundle Core SHA-256</th><td class="mono">${escapeHtml(pkg.digests.bundleSha256)}</td></tr>`,
    `<tr><th>Proof Package SHA-256</th><td class="mono">${escapeHtml(pkg.digests.proofPackageSha256)}</td></tr>`,
    `<tr><th>Conservation Delta / Double-Spend</th><td class="mono">${escapeHtml(pkg.verdict.conservationDeltaWei)} wei · Double-Spend: ${pkg.verdict.doubleSpendOk ? "PASS" : "FAIL"} (${pkg.verdict.uniqueNullifiers} unique nullifiers)</td></tr>`,
    "</tbody></table>",
    "<h2>2. Fulcio / Rekor Sigstore Enclave Verification</h2>",
    "<table><tbody>",
    `<tr><th>Status</th><td class="mono">${pkg.sigstoreEnclaveVerification.ok ? "PASS (3/3 OFFLINE LAYERS)" : "FAIL"}</td></tr>`,
    `<tr><th>Fulcio CA (P-384) / Rekor SET (P-256) / Leaf (P-256)</th><td class="mono">Fulcio=${String(pkg.sigstoreEnclaveVerification.checks.fulcioCaSignatureOk)} · Rekor=${String(pkg.sigstoreEnclaveVerification.checks.rekorSetSignatureOk)} (logIndex ${String(pkg.sigstoreEnclaveVerification.rekorLogIndex ?? "-")}) · Leaf=${String(pkg.sigstoreEnclaveVerification.checks.ecdsaP256SignatureOk)}</td></tr>`,
    `<tr><th>Signed Container Image Digest</th><td class="mono">${escapeHtml(pkg.sigstoreEnclaveVerification.imageDigest ?? "-")}</td></tr>`,
    `<tr><th>Git Commit SHA &amp; Workflow SAN</th><td class="mono">${escapeHtml(pkg.sigstoreEnclaveVerification.gitCommitSha ?? "-")} · ${escapeHtml(pkg.sigstoreEnclaveVerification.workflowUri ?? "-")}</td></tr>`,
    "</tbody></table>",
    "<h2>3. EIP-191 Cryptographic Signatures</h2>",
    "<table><tbody>",
    `<tr><th>Payer Manifest Signer</th><td class="mono">${escapeHtml(pkg.eip191Signatures.payerManifestEnvelope.recoveredSigner ?? "INVALID")} (${pkg.eip191Signatures.payerManifestEnvelope.verified ? "VALID" : "INVALID"})</td></tr>`,
    `<tr><th>Payer EIP-191 Signature</th><td class="mono">${escapeHtml(pkg.eip191Signatures.payerManifestEnvelope.signature)}</td></tr>`,
    `<tr><th>CLI Auditor Attestation Signer</th><td class="mono">${escapeHtml(pkg.eip191Signatures.cliAuditorAttestation.recoveredAuditor ?? "NONE")} (${escapeHtml(pkg.eip191Signatures.cliAuditorAttestation.status)})</td></tr>`,
    `<tr><th>CLI Auditor EIP-191 Signature</th><td class="mono">${escapeHtml(pkg.eip191Signatures.cliAuditorAttestation.signature ?? "Not attached")}</td></tr>`,
    "</tbody></table>",
    "<h2>4. BN254 Poseidon4 Per-Line Checks &amp; Observed Wei Flows</h2>",
    "<table><thead><tr><th>Line</th><th>Rail</th><th>Poseidon4</th><th>On-Chain Commitment</th></tr></thead><tbody>",
    poseidonRows || '<tr><td colspan="4">No private Poseidon4 lines in this scope.</td></tr>',
    "</tbody></table>",
    "<table><thead><tr><th>Token</th><th>Deposits</th><th>Lines Paid</th><th>Relayer Fees</th><th>Refunds</th><th>Residual</th></tr></thead><tbody>",
    flowRows,
    "</tbody></table>",
    "<h2>5. Embedded Verified Audit Proof JSON (Zero Secrets)</h2>",
    `<pre>${jsonEscaped}</pre>`,
    "</div>",
    "</body>",
    "</html>",
    "",
  ].join("\n");
}
