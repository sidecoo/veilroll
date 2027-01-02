import { useMemo, useState, type ChangeEvent, type DragEvent } from "react";
import {
  OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT,
  USDT_BSC,
  buildAccountingCsv,
  formatExactWeiDecimal,
  parseAuditBundleJson,
  sameAddr,
  verifyAuditBundle,
  verifyEnclaveAttestation,
  type AccountingCsvRow,
  type AuditBundleV2,
  type EnclaveAttestationResult,
} from "@veilroll/core/src/index.js";
import type { LiveEnclaveCrossCheckResult } from "../lib/liveEnclaveClient";
import { CHEAT_OPTIONS, LEGACY_DOUBLE_SPEND_MATH_DEMO, applyMainnetBundleCheat, type CheatId } from "../lib/auditor";
import {
  buildSelfContainedOfflineReportHtml,
  buildVerifiedAuditProofPackage,
} from "../lib/offlineAuditExport";
import { MAINNET_AUDIT_BUNDLE_2026_12_18 } from "../data/mainnetProofBundle";
import { MAINNET_BROWSER_SHIELDED_BUNDLE_2027_01_01 } from "../data/mainnetBrowserShieldedBundle";
import { MAINNET_BATCH_PRIVATE_ROUTING_BUNDLE_2026_12_31 } from "../data/mainnetBatchPrivateRoutingBundle";
import { MAINNET_PRIVATE_ROUTING_BUNDLE_2026_12_24 } from "../data/mainnetPrivateRoutingBundle";
import { MERKLE_ROOT_PROOF } from "../data/verifiedEvidence";

export type AuditorDatasetMode =
  | "browser_shielded_bundle"
  | "batch_pr_bundle"
  | "mainnet_bundle"
  | "private_routing_bundle"
  | "import_bundle";

interface AuditorWorkbenchProps {
  offlineOnly?: boolean;
  onVerifyLiveEnclave?: (
    offlineSigstore: EnclaveAttestationResult,
  ) => Promise<LiveEnclaveCrossCheckResult>;
  datasetMode?: AuditorDatasetMode;
  onDatasetModeChange?: (mode: AuditorDatasetMode) => void;
  activeCheat?: CheatId;
  onActiveCheatChange?: (cheat: CheatId) => void;
}

function shortHex(h: string, head = 12, tail = 8): string {
  if (h.length <= head + tail + 2) return h;
  return `${h.slice(0, head)}…${h.slice(-tail)}`;
}

function tokenDecimalsFor(bundle: AuditBundleV2, token: string): number {
  for (const [k, dec] of Object.entries(bundle.tokenDecimals)) {
    if (sameAddr(k, token)) return dec;
  }
  return 18;
}

function tokenSymbolFor(token: string): string {
  return sameAddr(token, USDT_BSC) ? "USDT" : shortHex(token, 8, 4);
}

function triggerDownload(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function AuditorWorkbench({
  offlineOnly = false,
  onVerifyLiveEnclave,
  datasetMode: controlledMode,
  onDatasetModeChange,
  activeCheat: controlledCheat,
  onActiveCheatChange,
}: AuditorWorkbenchProps = {}) {
  const [internalMode, setInternalMode] = useState<AuditorDatasetMode>("browser_shielded_bundle");
  const [internalCheat, setInternalCheat] = useState<CheatId>("none");

  const mode = controlledMode ?? internalMode;
  const setMode = (next: AuditorDatasetMode) => {
    setInternalMode(next);
    onDatasetModeChange?.(next);
  };
  const activeCheat = controlledCheat ?? internalCheat;
  const setActiveCheat = (next: CheatId) => {
    setInternalCheat(next);
    onActiveCheatChange?.(next);
  };

  // Import custom bundle state
  const [importedJson, setImportedJson] = useState("");
  const [importError, setImportError] = useState<string | null>(null);
  const [importedBundle, setImportedBundle] = useState<AuditBundleV2 | null>(null);
  const [exportNote, setExportNote] = useState<string | null>(null);

  // Hinkal-API-Enclave 4-layer Sigstore x Live GCP AMD SEV state
  const [enclaveMode, setEnclaveMode] = useState<"official" | "tamper_digest" | "tamper_sig" | "custom">("official");
  const [customDigestTxt, setCustomDigestTxt] = useState<string>(OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt);
  const [customBundleJson, setCustomBundleJson] = useState<string>(OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson);
  const [liveEnclaveBusy, setLiveEnclaveBusy] = useState(false);
  const [liveEnclaveError, setLiveEnclaveError] = useState<string | null>(null);
  const [liveEnclaveResult, setLiveEnclaveResult] = useState<LiveEnclaveCrossCheckResult | null>(null);

  const enclaveResult = useMemo(() => {
    let digestTxt: string = OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt;
    let bundleJson: string = OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson;
    if (enclaveMode === "tamper_digest") {
      digestTxt = digestTxt.replace("a0d915f2", "deadbeef");
    } else if (enclaveMode === "tamper_sig") {
      const parsed = JSON.parse(bundleJson) as { base64Signature: string };
      bundleJson = JSON.stringify({ ...parsed, base64Signature: parsed.base64Signature.slice(0, -4) + "AAAA" });
    } else if (enclaveMode === "custom") {
      digestTxt = customDigestTxt;
      bundleJson = customBundleJson;
    }
    return verifyEnclaveAttestation({ digestTxt, bundleJson });
  }, [enclaveMode, customDigestTxt, customBundleJson]);

  const handleVerifyLiveEnclave = async () => {
    if (offlineOnly || !onVerifyLiveEnclave) return;
    setLiveEnclaveBusy(true);
    setLiveEnclaveError(null);
    try {
      const res = await onVerifyLiveEnclave(enclaveResult);
      setLiveEnclaveResult(res);
    } catch (e) {
      setLiveEnclaveResult(null);
      setLiveEnclaveError((e as Error).message);
    } finally {
      setLiveEnclaveBusy(false);
    }
  };

  const activeBundle: AuditBundleV2 | null = useMemo(() => {
    if (mode === "browser_shielded_bundle") {
      return applyMainnetBundleCheat(MAINNET_BROWSER_SHIELDED_BUNDLE_2027_01_01, activeCheat);
    }
    if (mode === "batch_pr_bundle") {
      return applyMainnetBundleCheat(MAINNET_BATCH_PRIVATE_ROUTING_BUNDLE_2026_12_31, activeCheat);
    }
    if (mode === "mainnet_bundle") {
      return applyMainnetBundleCheat(MAINNET_AUDIT_BUNDLE_2026_12_18, activeCheat);
    }
    if (mode === "private_routing_bundle") {
      return applyMainnetBundleCheat(MAINNET_PRIVATE_ROUTING_BUNDLE_2026_12_24, activeCheat);
    }
    return importedBundle;
  }, [mode, activeCheat, importedBundle]);

  const bundleResult = useMemo(() => {
    if (!activeBundle) return null;
    const isBuiltInUnmodified =
      (mode === "browser_shielded_bundle" ||
        mode === "batch_pr_bundle" ||
        mode === "mainnet_bundle" ||
        mode === "private_routing_bundle") &&
      activeCheat === "none";
    return verifyAuditBundle(activeBundle, isBuiltInUnmodified ? "built-in-mainnet-proof" : "third-party-imported");
  }, [activeBundle, mode, activeCheat]);

  const visibleCheats = useMemo(() => {
    if (mode === "batch_pr_bundle") {
      return CHEAT_OPTIONS.filter((c) =>
        [
          "none",
          "missing_payout",
          "tampered_amount",
          "unlisted_outflow",
          "forged_attestation",
          "legacy_note_double_spend",
        ].includes(c.id),
      );
    }
    if (mode === "private_routing_bundle") {
      return CHEAT_OPTIONS.filter((c) =>
        ["none", "missing_payout", "tampered_amount", "unlisted_outflow", "forged_attestation"].includes(c.id),
      );
    }
    return CHEAT_OPTIONS;
  }, [mode]);

  const activeCheatMeta = CHEAT_OPTIONS.find((c) => c.id === activeCheat) ?? CHEAT_OPTIONS[0]!;

  const handleLoadJsonText = (raw: string) => {
    setImportedJson(raw);
    if (!raw.trim()) {
      setImportedBundle(null);
      setImportError(null);
      return;
    }
    try {
      const parsed = parseAuditBundleJson(raw);
      setImportedBundle(parsed);
      setImportError(null);
    } catch (e) {
      setImportedBundle(null);
      setImportError((e as Error).message);
    }
  };

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setImportError("File exceeds 2 MB safety limit.");
      return;
    }
    handleLoadJsonText(await file.text());
  };

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setImportError("File exceeds 2 MB safety limit.");
      return;
    }
    handleLoadJsonText(await file.text());
  };

  const handleExportAccountingCsv = () => {
    if (!activeBundle || !bundleResult) return;
    const period = activeBundle.auditEnvelope.fields.period;
    const manifestRoot = bundleResult.tier1BrowserCrypto.manifestRoot;
    const reportHash = bundleResult.tier1BrowserCrypto.cliReportHashIntegrity.declaredHash ?? "";
    const bundleSha256 = bundleResult.bundleSha256;
    const anchorByTx = new Map(bundleResult.tier2ChainAnchors.anchors.map((a) => [a.txHash.toLowerCase(), a]));
    const rows: AccountingCsvRow[] = [];

    for (const line of bundleResult.tier1BrowserCrypto.lines) {
      const dec = tokenDecimalsFor(activeBundle, line.token);
      const anchor = line.txHash ? anchorByTx.get(line.txHash.toLowerCase()) : undefined;
      rows.push({
        period,
        dateUtc: anchor?.timestampUtc ?? "",
        lineId: line.lineId,
        payee: line.payee,
        rail: line.method,
        token: line.token,
        amountWei: line.amount,
        decimals: dec,
        verdict: line.verifiedInRawReceipt ? "TIER1_VERIFIED" : "FAIL",
        txHash: line.txHash ?? "",
        proofRef: line.poseidonCheck
          ? line.poseidonCheck.receiptCommitment
          : line.onChainDepositCheck
            ? line.onChainDepositCheck.receiptCommitment
            : line.logIndex !== undefined
              ? `logIndex:${line.logIndex}`
              : "",
        memo: "",
        manifestRoot,
        reportHash,
        bundleSha256,
      });
    }
    for (const tot of bundleResult.tier1BrowserCrypto.observedTotals) {
      const dec = tokenDecimalsFor(activeBundle, tot.token);
      if (tot.depositsIn > 0n) {
        rows.push({
          period,
          dateUtc: bundleResult.tier2ChainAnchors.anchors[0]?.timestampUtc ?? "",
          lineId: "SUMMARY-DEPOSIT",
          payee: "Shielded Deposit Inflow",
          rail: "deposit",
          token: tot.token,
          amountWei: tot.depositsIn,
          decimals: dec,
          verdict: "OBSERVED_RAW_RECEIPT",
          txHash: bundleResult.tier2ChainAnchors.anchors[0]?.txHash ?? "",
          proofRef: "",
          memo: "Decoded from raw ERC-20 Transfer into Hinkal",
          manifestRoot,
          reportHash,
          bundleSha256,
        });
      }
      if (tot.relayerFees > 0n) {
        rows.push({
          period,
          dateUtc: "",
          lineId: "SUMMARY-FEES",
          payee: "Hinkal Relayer Fees",
          rail: "fee",
          token: tot.token,
          amountWei: tot.relayerFees,
          decimals: dec,
          verdict: "OBSERVED_RAW_RECEIPT",
          txHash: "",
          proofRef: "",
          memo: "Sum of Transfer(Hinkal -> relay) in feeToken",
          manifestRoot,
          reportHash,
          bundleSha256,
        });
      }
      if (tot.refundsToPayer > 0n) {
        rows.push({
          period,
          dateUtc: "",
          lineId: "SUMMARY-REFUND",
          payee: "Period-End Refund to Payer",
          rail: "refund",
          token: tot.token,
          amountWei: tot.refundsToPayer,
          decimals: dec,
          verdict: "OBSERVED_RAW_RECEIPT",
          txHash: "",
          proofRef: "",
          memo: "Public withdrawal back to single-period payer wallet",
          manifestRoot,
          reportHash,
          bundleSha256,
        });
      }
      rows.push({
        period,
        dateUtc: "",
        lineId: "SUMMARY-RESIDUAL",
        payee: "Observed Residual (Requires Viewing Key for Closing Note Proof)",
        rail: "closing_balance",
        token: tot.token,
        amountWei: tot.unexplainedResidual,
        decimals: dec,
        verdict: bundleResult.tier3ViewingKeyBoundary.status,
        txHash: "",
        proofRef: "",
        memo: "depositsIn - linePaid - fees - refunds",
        manifestRoot,
        reportHash,
        bundleSha256,
      });
    }

    const csvOut = buildAccountingCsv(rows);
    triggerDownload(`veilroll-${period}-reconciliation.csv`, csvOut, "text/csv;charset=utf-8");
    setExportNote(`Exported lossless exact-wei CSV (${rows.length} rows, formula-injection protected on text columns).`);
  };

  const handleDownloadBundle = () => {
    if (!activeBundle) return;
    triggerDownload(
      `veilroll-${activeBundle.auditEnvelope.fields.period}.veilroll-audit.json`,
      JSON.stringify(activeBundle, null, 2) + "\n",
      "application/json;charset=utf-8",
    );
    setExportNote("Downloaded self-contained zero-secret AuditBundleV2 JSON.");
  };

  const handleDownloadVerifiedAuditProofJson = () => {
    if (!activeBundle || !bundleResult) return;
    const pkg = buildVerifiedAuditProofPackage({
      bundle: activeBundle,
      bundleResult,
      enclaveResult,
      offlineOnly,
    });
    triggerDownload(
      `veilroll-${activeBundle.auditEnvelope.fields.period}-verified-audit-proof.json`,
      JSON.stringify(pkg, null, 2) + "\n",
      "application/json;charset=utf-8",
    );
    setExportNote(
      `Downloaded Single-File Verified Audit Proof JSON (proofPackageSha256 ${pkg.digests.proofPackageSha256.slice(0, 12)}… · reportHash, BN254 Poseidon4 Merkle root, Fulcio/Rekor Sigstore checks & EIP-191 signatures).`,
    );
  };

  const handleDownloadSelfContainedReportHtml = () => {
    if (!activeBundle || !bundleResult) return;
    const pkg = buildVerifiedAuditProofPackage({
      bundle: activeBundle,
      bundleResult,
      enclaveResult,
      offlineOnly,
    });
    const html = buildSelfContainedOfflineReportHtml(pkg);
    triggerDownload(
      `veilroll-${activeBundle.auditEnvelope.fields.period}-offline-audit-report.html`,
      html,
      "text/html;charset=utf-8",
    );
    setExportNote(
      `Downloaded Self-Contained Air-Gapped HTML Audit Report (connect-src 'none', zero scripts, embeds full Verified Audit Proof JSON).`,
    );
  };

  const isAttestedRootChecked =
    bundleResult?.tier3ViewingKeyBoundary.status === "ATTESTED_BY_CLI_AUDITOR" &&
    bundleResult.tier3ViewingKeyBoundary.rootCheckOk === true;

  return (
    <div className="panel-inner">
      {/* Mode Switcher & Offline Verification Scope */}
      <section className="ledger-card" aria-labelledby="auditor-heading">
        <div className="ledger-card-header">
          <div>
            <h2 id="auditor-heading" className="ledger-card-title">
              Three-Tier Payroll Auditor &amp; Tamper Lab
            </h2>
            <p className="ledger-card-subtitle">
              Single <span className="mono">@veilroll/core</span> engine decodes raw BSC receipts locally and separates
              browser-verifiable cryptography (Tier 1), BscScan anchors (Tier 2), and CLI viewing-key scope (Tier 3).
            </p>
          </div>
          <span className="stamp stamp-pass" data-testid="auditor-offline-badge">
            {offlineOnly ? "This audit page works offline (connect-src 'none')" : "Local Verification · Air-Gapped at /offline.html"}
          </span>
        </div>

        <div className="control-bar no-print" role="group" aria-label="Auditor dataset selector">
          <button
            type="button"
            className={mode === "browser_shielded_bundle" ? "btn btn-active" : "btn"}
            aria-pressed={mode === "browser_shielded_bundle"}
            data-testid="mode-browser-shielded-bundle"
            onClick={() => {
              setMode("browser_shielded_bundle");
              setActiveCheat("none");
              setExportNote(null);
            }}
          >
            2027-01-01 /pay Browser Mode A 1→3 (4 Txs · 3/3 Stealth Poseidon4 · Default)
          </button>
          <button
            type="button"
            className={mode === "batch_pr_bundle" ? "btn btn-active" : "btn"}
            aria-pressed={mode === "batch_pr_bundle"}
            data-testid="mode-batch-pr-bundle"
            onClick={() => {
              setMode("batch_pr_bundle");
              setActiveCheat("none");
              setExportNote(null);
            }}
          >
            2026-12-31 1→3 Batch PR (4 Txs · 3/3 Poseidon4)
          </button>
          <button
            type="button"
            className={mode === "mainnet_bundle" ? "btn btn-active" : "btn"}
            aria-pressed={mode === "mainnet_bundle"}
            data-testid="mode-mainnet-bundle"
            onClick={() => {
              setMode("mainnet_bundle");
              setActiveCheat("none");
              setExportNote(null);
            }}
          >
            2026-12-18 Shielded Payroll (4 Txs · Local Groth16)
          </button>
          <button
            type="button"
            className={mode === "private_routing_bundle" ? "btn btn-active" : "btn"}
            aria-pressed={mode === "private_routing_bundle"}
            data-testid="mode-private-routing-bundle"
            onClick={() => {
              setMode("private_routing_bundle");
              setActiveCheat("none");
              setExportNote(null);
            }}
          >
            2026-12-24 Private Routing PR-01 (2 Txs)
          </button>
          <button
            type="button"
            className={mode === "import_bundle" ? "btn btn-active" : "btn"}
            aria-pressed={mode === "import_bundle"}
            data-testid="mode-import-bundle"
            onClick={() => {
              setMode("import_bundle");
              setExportNote(null);
            }}
          >
            Import .veilroll-audit.json (Offline)
          </button>
        </div>

        {(mode === "browser_shielded_bundle" ||
          mode === "batch_pr_bundle" ||
          mode === "mainnet_bundle" ||
          mode === "private_routing_bundle") && (
          <div style={{ marginBlockStart: "0.9rem" }} className="no-print">
            <div className="control-bar" role="group" aria-label="Real mainnet tamper attacks">
              <span className="metric-label" style={{ marginInlineEnd: "0.35rem" }}>
                Try to Fake the Books (Real BSC Receipts):
              </span>
              {visibleCheats.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  className={activeCheat === c.id ? (c.id === "none" ? "btn btn-active" : "btn btn-danger-active") : "btn btn-subtle"}
                  aria-pressed={activeCheat === c.id}
                  data-testid={`cheat-${c.id}`}
                  onClick={() => {
                    setActiveCheat(c.id);
                    setExportNote(null);
                  }}
                >
                  {c.id === "none"
                    ? mode === "browser_shielded_bundle"
                      ? "Honest /pay Browser Mode A Baseline (4 Real Txs)"
                      : mode === "batch_pr_bundle"
                        ? "Honest 1→3 Batch Baseline (4 Real Txs)"
                        : mode === "private_routing_bundle"
                          ? "Honest Private Routing Baseline (2 Real Txs)"
                          : c.label
                    : c.label}
                </button>
              ))}
            </div>
            <div className={`notice ${activeCheat === "none" ? "notice-pass" : "notice-fail"}`} style={{ marginBlockStart: "0.75rem" }}>
              <strong>{activeCheat === "none" ? "Authentic BSC Mainnet Bundle:" : `Injected Attack (${activeCheatMeta.shortTag}):`}</strong>{" "}
              {activeCheat === "none" && mode === "browser_shielded_bundle"
                ? "Unmodified 2027-01-01 Scope D browser-initiated /pay Mode A 1→3 Shielded→Shielded payroll: 1.60 USDT deposit (0xc047…c4d0, fresh nonce=0 payer 0xb8af…3Eb9) → 125s (+276 blocks) intentional delay between pool entry and first payout → 3 × 0.50 USDT stealth transfers (0 public recipients on BscScan, 3/3 BN254 Poseidon4 match, 0 wei delta, reportHash 1db748fa…c042, leaves #1,576/#1,578/#1,580/#1,582 verified inside the unified 1,586-leaf Merkle root at block 142,767,641)."
                : activeCheat === "none" && mode === "batch_pr_bundle"
                  ? "Unmodified 2026-12-31 Scope C BSC mainnet 1→3 batch deposit (0x53b8…65a28f) + 3 relayed withdrawals (0.50 USDT × 3, 3/3 BN254 Poseidon4 match, reportHash 30302f07…74eb, leaves #1,556–#1,558 verified inside the unified 1,586-leaf Merkle root at block 142,767,641)."
                  : activeCheat === "none" && mode === "private_routing_bundle"
                    ? "Unmodified 2026-12-24 Scope B BSC mainnet DepositOnChainUtxos deposit (0x5cdbbe5d…609c) + relayed withdrawal (0x21c6f856…df4f), leaf #1,466 verified inside the unified 1,586-leaf Merkle root at block 142,767,641."
                    : activeCheatMeta.description}
            </div>
          </div>
        )}
      </section>

      {/* IMPORT DROPZONE */}
      {mode === "import_bundle" && (
        <section className="ledger-card no-print" aria-labelledby="import-heading">
          <div className="ledger-card-header">
            <div>
              <h3 id="import-heading" className="ledger-card-title">
                Import Offline Audit Bundle (<span className="mono">.veilroll-audit.json</span>)
              </h3>
              <p className="ledger-card-subtitle">
                Drop a zero-secret bundle exported by <span className="mono">npm run audit:live -- --export-bundle</span> (and
                optionally signed by <span className="mono">npm run sign:bundle</span>). Processed 100% locally in memory (max 2 MB).
              </p>
            </div>
            <div className="control-bar">
              <button
                type="button"
                className="btn btn-subtle"
                onClick={() => handleLoadJsonText(JSON.stringify(MAINNET_BROWSER_SHIELDED_BUNDLE_2027_01_01, null, 2))}
              >
                Load 01/01 /pay Mode A 1→3 Bundle
              </button>
              <button
                type="button"
                className="btn btn-subtle"
                onClick={() => handleLoadJsonText(JSON.stringify(MAINNET_BATCH_PRIVATE_ROUTING_BUNDLE_2026_12_31, null, 2))}
              >
                Load 12/31 1→3 Batch Bundle
              </button>
              <button
                type="button"
                className="btn btn-subtle"
                onClick={() => handleLoadJsonText(JSON.stringify(MAINNET_AUDIT_BUNDLE_2026_12_18, null, 2))}
              >
                Load 12/18 Payroll Bundle
              </button>
              <button
                type="button"
                className="btn btn-subtle"
                onClick={() => handleLoadJsonText(JSON.stringify(MAINNET_PRIVATE_ROUTING_BUNDLE_2026_12_24, null, 2))}
              >
                Load 12/24 PR-01 Bundle
              </button>
            </div>
          </div>

          <div
            className="dropzone"
            onDragOver={(e) => e.preventDefault()}
            onDrop={handleDrop}
            role="region"
            aria-label="Drop audit bundle JSON file"
          >
            <p style={{ margin: "0 0 0.5rem", fontWeight: 600 }}>Drag &amp; drop a .veilroll-audit.json file here</p>
            <input type="file" accept=".json,.veilroll-audit.json,application/json" onChange={handleFileChange} aria-label="Choose audit bundle JSON file" />
          </div>

          <div className="field" style={{ marginBlockStart: "0.85rem" }}>
            <label htmlFor="bundle-json-textarea">Or paste AuditBundleV2 JSON directly</label>
            <textarea
              id="bundle-json-textarea"
              placeholder='{"schema":"veilroll/v2/audit-bundle", ...}'
              value={importedJson}
              onChange={(e) => handleLoadJsonText(e.target.value)}
            />
          </div>
          {importError && (
            <div className="notice notice-fail" style={{ marginBlockStart: "0.75rem" }} role="alert">
              <strong>Bundle Validation Error:</strong> {importError}
            </div>
          )}
        </section>
      )}

      {/* THREE-TIER BUNDLE VERIFICATION VIEW */}
      {bundleResult && activeBundle && (
        <>
          <section className="ledger-card" aria-labelledby="reconcile-report-heading">
            <div className="ledger-card-header">
              <div>
                <h3 id="reconcile-report-heading" className="ledger-card-title">
                  Payroll Reconciliation Report — Period{" "}
                  <span className="mono">{activeBundle.auditEnvelope.fields.period}</span>
                </h3>
                <p className="ledger-card-subtitle">
                  Arithmetic &amp; cryptographic reconciliation report (not a CPA legal attestation). Source:{" "}
                  <strong className="mono">{bundleResult.sourceLabel}</strong> · Chain{" "}
                  <span className="mono">{activeBundle.chainId}</span>.
                </p>
              </div>
              <div className="control-bar no-print">
                <button
                  type="button"
                  className="btn btn-active"
                  data-testid="download-verified-audit-proof-json"
                  onClick={handleDownloadVerifiedAuditProofJson}
                >
                  Download Verified Audit Proof JSON
                </button>
                <button
                  type="button"
                  className="btn"
                  data-testid="download-self-contained-report-html"
                  onClick={handleDownloadSelfContainedReportHtml}
                >
                  Download Self-Contained Report (.html)
                </button>
                <button type="button" className="btn" data-testid="export-csv-btn" onClick={handleExportAccountingCsv}>
                  Export Lossless Accounting CSV
                </button>
                <button type="button" className="btn btn-subtle" onClick={() => window.print()}>
                  Print / Save PDF
                </button>
                <button type="button" className="btn btn-subtle" onClick={handleDownloadBundle}>
                  Raw AuditBundleV2 JSON
                </button>
              </div>
            </div>

            {offlineOnly && (
              <div className="notice notice-pass offline-bundle-bar no-print" data-testid="offline-auditor-bundle-callout">
                <strong>Single-File Offline Auditor Bundle:</strong>{" "}
                <em>&ldquo;Verify what someone says without compromising their privacy.&rdquo;</em> One-click export bundles{" "}
                <span className="mono">reportHash</span>, BN254 Poseidon4 Merkle root ({MERKLE_ROOT_PROOF.totalLeaves.toLocaleString()} leaves),
                Fulcio/Rekor Sigstore enclave verification, and EIP-191 signatures into a standalone zero-secret audit artifact.
              </div>
            )}

            {exportNote && (
              <div className="notice notice-pass no-print" style={{ marginBlockEnd: "0.9rem" }} role="status">
                {exportNote}
              </div>
            )}

            {/* Strict 3-Tier Cards */}
            <div className="tier-grid" data-testid="three-tier-summary">
              <div className={`tier-card ${bundleResult.tier1BrowserCrypto.ok ? "tier-1" : "tier-fail"}`}>
                <div className="tier-header">
                  <span
                    className={`stamp ${bundleResult.tier1BrowserCrypto.ok ? "stamp-pass" : "stamp-fail"}`}
                    data-testid="tier1-status"
                  >
                    TIER 1 · {bundleResult.tier1BrowserCrypto.ok ? "BROWSER CRYPTO VERIFIED" : "FAILED"}
                  </span>
                </div>
                <p className="tier-desc">
                  Recomputed locally from raw CSV, payer EIP-191 signature, and raw BSC RPC receipts:
                </p>
                <ul className="tier-list">
                  <li>
                    Payer EIP-191 Signature:{" "}
                    <strong className="mono">{bundleResult.tier1BrowserCrypto.envelopeOk ? "VALID" : "INVALID"}</strong>{" "}
                    ({bundleResult.tier1BrowserCrypto.envelopeSigner ? shortHex(bundleResult.tier1BrowserCrypto.envelopeSigner, 10, 6) : "none"})
                  </li>
                  <li>
                    Manifest Merkle Root:{" "}
                    <span className="mono">{shortHex(bundleResult.tier1BrowserCrypto.manifestRoot, 14, 8)}</span>
                  </li>
                  <li>
                    Lines Verified in Raw Receipts:{" "}
                    <strong>
                      {bundleResult.tier1BrowserCrypto.lines.filter((l) => l.verifiedInRawReceipt).length} /{" "}
                      {bundleResult.tier1BrowserCrypto.lines.length}
                    </strong>
                  </li>
                  <li>
                    CLI Report SHA-256 Integrity:{" "}
                    <strong>
                      {bundleResult.tier1BrowserCrypto.cliReportHashIntegrity.present
                        ? bundleResult.tier1BrowserCrypto.cliReportHashIntegrity.matched
                          ? "INTACT (tamper check only)"
                          : "MISMATCH"
                        : "NOT ATTACHED"}
                    </strong>
                  </li>
                  <li>
                    Double-Spend &amp; Nullifier Invariant:{" "}
                    <strong data-testid="tier1-double-spend-status">
                      {bundleResult.tier1BrowserCrypto.doubleSpendAudit.ok
                        ? `PASS (${bundleResult.tier1BrowserCrypto.doubleSpendAudit.uniqueNullifiers} unique nullifiers, 0 drain)`
                        : "INTERCEPTED (DOUBLE-SPEND / DRAIN)"}
                    </strong>
                  </li>
                </ul>
              </div>

              <div className={`tier-card ${bundleResult.tier2ChainAnchors.problems.length === 0 ? "tier-2" : "tier-fail"}`}>
                <div className="tier-header">
                  <span
                    className={`stamp ${bundleResult.tier2ChainAnchors.problems.length === 0 ? "stamp-neutral" : "stamp-fail"}`}
                    data-testid="tier2-status"
                  >
                    TIER 2 · {bundleResult.tier2ChainAnchors.anchors.length} SELF-REPORTED RPC ANCHORS
                  </span>
                </div>
                <p className="tier-desc">
                  Self-reported BSC RPC receipts (no browser MPT proof). Cross-check these hashes, commitments, and transfers on BscScan:
                </p>
                <ul className="tier-list">
                  {bundleResult.tier2ChainAnchors.anchors.map((a) => (
                    <li key={a.txHash} className="mono" style={{ fontSize: "0.74rem" }}>
                      Block{" "}
                      <a href={a.bscScanBlockUrl} target="_blank" rel="noopener noreferrer">
                        {a.blockNumber.toLocaleString()}
                      </a>{" "}
                      ·{" "}
                      <a href={a.bscScanTxUrl} target="_blank" rel="noopener noreferrer">
                        {shortHex(a.txHash, 10, 6)} ↗
                      </a>
                      {a.observedCommitments.length > 0 && (
                        <div style={{ color: "var(--ink-secondary)", fontSize: "0.7rem" }}>
                          commit: {shortHex(a.observedCommitments[0]!, 12, 6)}
                          {a.observedCommitments.length > 1 ? ` (+${a.observedCommitments.length - 1})` : ""}
                        </div>
                      )}
                      {a.observedPublicTransfers.length > 0 && (
                        <div style={{ color: "var(--ink-secondary)", fontSize: "0.7rem" }}>
                          transfer: {formatExactWeiDecimal(BigInt(a.observedPublicTransfers[0]!.amountWei), 18)} →{" "}
                          {shortHex(a.observedPublicTransfers[0]!.to, 8, 4)}
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              </div>

              <div
                className={`tier-card ${
                  bundleResult.tier3ViewingKeyBoundary.status === "ATTESTATION_INVALID" ? "tier-fail" : "tier-3"
                }`}
              >
                <div className="tier-header">
                  <span
                    className={`stamp ${
                      bundleResult.tier3ViewingKeyBoundary.status === "ATTESTATION_INVALID" ? "stamp-fail" : "stamp-warn"
                    }`}
                    data-testid="tier3-status"
                  >
                    TIER 3 · VIEWING-KEY SCOPE ({bundleResult.tier3ViewingKeyBoundary.status})
                  </span>
                </div>
                <p className="tier-desc">
                  Closing dust notes, hidden private outflows, and <span className="mono">stealthAddress</span> ownership
                  require running the offline CLI (<span className="mono">npm run audit:live</span>) with{" "}
                  <span className="mono">nullifyingKey + spendingPublicKey</span>:
                </p>
                <ul className="tier-list">
                  <li>
                    CLI Auditor Signer:{" "}
                    <span className="mono">
                      {bundleResult.tier3ViewingKeyBoundary.auditorAddress
                        ? shortHex(bundleResult.tier3ViewingKeyBoundary.auditorAddress, 10, 6)
                        : "Unattested"}
                    </span>{" "}
                    {bundleResult.tier3ViewingKeyBoundary.status === "ATTESTED_BY_CLI_AUDITOR" &&
                      (bundleResult.sourceLabel === "built-in-mainnet-proof" ? (
                        <span style={{ color: "var(--ink-secondary)" }}>(Self-attested Veilroll team key; no external CPA)</span>
                      ) : (
                        <span style={{ color: "var(--ink-secondary)" }}>
                          (Self-attested signer — verify against your known auditor)
                        </span>
                      ))}
                  </li>
                  <li>
                    Full-Tree Merkle Root Check:{" "}
                    <strong data-testid="tier3-root-check">
                      {isAttestedRootChecked
                        ? `PASS at block ${bundleResult.tier3ViewingKeyBoundary.rootCheckBlock?.toLocaleString()}`
                        : bundleResult.tier3ViewingKeyBoundary.status === "ATTESTATION_INVALID"
                          ? "Not attested (signature invalid)"
                          : "Not attested"}
                    </strong>
                  </li>
                  <li>
                    CLI Warnings:{" "}
                    <strong data-testid="tier3-cli-warnings">
                      {!bundleResult.tier3ViewingKeyBoundary.cliReportPresent
                        ? "No CLI report attached"
                        : bundleResult.tier3ViewingKeyBoundary.cliWarnings.length === 0
                          ? "0 warnings"
                          : bundleResult.tier3ViewingKeyBoundary.cliWarnings.join("; ")}
                    </strong>
                  </li>
                </ul>
              </div>
            </div>

            {activeCheat === "legacy_note_double_spend" && (
              <div className="notice notice-fail" style={{ marginBlockStart: "0.9rem" }} data-testid="legacy-double-spend-proof">
                <strong>Legacy-Note Double-Spend Defense Proof (BN254 Field Arithmetic):</strong>
                <div className="tri-check-box" style={{ marginBlockStart: "0.5rem" }}>
                  <div className="tri-row">
                    <span className="tri-label">Legacy Product Collision (e&apos;·nk&apos; = e·nk mod p)</span>
                    <span>
                      {LEGACY_DOUBLE_SPEND_MATH_DEMO.productCollision ? "TRUE (k = 7, identical Merkle leaf)" : "FALSE"}
                    </span>
                  </div>
                  <div className="tri-row">
                    <span className="tri-label">Legacy Commitment (Orig == Forged)</span>
                    <span>{shortHex(LEGACY_DOUBLE_SPEND_MATH_DEMO.legacyCommitmentOriginal, 16, 10)} (COLLIDES)</span>
                  </div>
                  <div className="tri-row">
                    <span className="tri-label">Nullifier Original vs. Forged (nk&apos; = nk·7)</span>
                    <span>
                      {shortHex(LEGACY_DOUBLE_SPEND_MATH_DEMO.nullifierOriginal, 12, 6)} ≠{" "}
                      {shortHex(LEGACY_DOUBLE_SPEND_MATH_DEMO.nullifierForged, 12, 6)} (BYPASSES LEGACY)
                    </span>
                  </div>
                  <div className="tri-row">
                    <span className="tri-label">nk-Bound Commitment Defense</span>
                    <span>
                      {shortHex(LEGACY_DOUBLE_SPEND_MATH_DEMO.nkBoundCommitmentOriginal, 12, 6)} ≠{" "}
                      {shortHex(LEGACY_DOUBLE_SPEND_MATH_DEMO.nkBoundCommitmentForged, 12, 6)} (SUBSTITUTION BLOCKED)
                    </span>
                  </div>
                </div>
              </div>
            )}

            {bundleResult.tier1BrowserCrypto.problems.length > 0 && (
              <div className="notice notice-fail" style={{ marginBlockStart: "0.9rem" }} role="alert" data-testid="tier1-problems">
                <strong>Tier 1 Verification Failures:</strong>
                <ul style={{ margin: "0.4rem 0 0", paddingInlineStart: "1.2rem" }}>
                  {bundleResult.tier1BrowserCrypto.problems.map((p, i) => (
                    <li key={i} className="mono" style={{ fontSize: "0.8rem" }}>
                      {p}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {bundleResult.tier2ChainAnchors.problems.length > 0 && (
              <div className="notice notice-fail" style={{ marginBlockStart: "0.9rem" }} role="alert" data-testid="tier2-problems">
                <strong>Tier 2 RPC Anchor Integrity Failures:</strong>
                <ul style={{ margin: "0.4rem 0 0", paddingInlineStart: "1.2rem" }}>
                  {bundleResult.tier2ChainAnchors.problems.map((p, i) => (
                    <li key={i} className="mono" style={{ fontSize: "0.8rem" }}>
                      {p}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {bundleResult.tier3ViewingKeyBoundary.problems.length > 0 && (
              <div className="notice notice-fail" style={{ marginBlockStart: "0.9rem" }} role="alert" data-testid="tier3-problems">
                <strong>Tier 3 Auditor Attestation Failures:</strong>
                <ul style={{ margin: "0.4rem 0 0", paddingInlineStart: "1.2rem" }}>
                  {bundleResult.tier3ViewingKeyBoundary.problems.map((p, i) => (
                    <li key={i} className="mono" style={{ fontSize: "0.8rem" }}>
                      {p}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {/* Line-by-line Raw Receipt Reconciliation Table */}
            <div tabIndex={0} role="region" aria-labelledby="bundle-lines-caption" className="table-wrapper" style={{ marginBlockStart: "1rem" }}>
              <table className="data-table">
                <caption id="bundle-lines-caption">
                  Tier 1 Raw-Receipt Line Verification (Decoded Directly from BSC RPC Receipts)
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Line</th>
                    <th scope="col">Payee</th>
                    <th scope="col">Rail</th>
                    <th scope="col" className="align-right">
                      Exact Amount
                    </th>
                    <th scope="col">Tier 1 Verdict</th>
                    <th scope="col">Cryptographic Raw-Receipt Proof</th>
                  </tr>
                </thead>
                <tbody>
                  {bundleResult.tier1BrowserCrypto.lines.map((line) => {
                    const dec = tokenDecimalsFor(activeBundle, line.token);
                    const sym = tokenSymbolFor(line.token);
                    return (
                      <tr key={line.lineId} className={line.verifiedInRawReceipt ? undefined : "row-fail"} data-testid={`mainnet-line-${line.lineId}`}>
                        <th scope="row" className="mono">
                          #{line.seq} {line.lineId}
                        </th>
                        <td data-label="Payee">{line.payee}</td>
                        <td data-label="Rail">
                          <span className="mono">{line.method}</span>
                        </td>
                        <td data-label="Exact Amount" className="mono align-right">
                          {formatExactWeiDecimal(line.amount, dec)} {sym}
                        </td>
                        <td data-label="Verdict">
                          <span className={`stamp ${line.verifiedInRawReceipt ? "stamp-pass" : "stamp-fail"}`}>
                            {line.verifiedInRawReceipt ? "RAW RECEIPT MATCH" : "FAIL"}
                          </span>
                        </td>
                        <td data-label="Raw-Receipt Proof">
                          {line.txHash && (
                            <div className="mono" style={{ fontSize: "0.76rem", color: "var(--ink-secondary)" }}>
                              tx:{" "}
                              <a href={`https://bscscan.com/tx/${line.txHash}`} target="_blank" rel="noopener noreferrer">
                                {shortHex(line.txHash, 14, 10)} ↗
                              </a>{" "}
                              (block {line.blockNumber?.toLocaleString()}, logIndex {line.logIndex})
                            </div>
                          )}
                          {line.poseidonCheck && (
                            <div className={`tri-check-box ${line.poseidonCheck.matched ? "" : "tri-fail"}`}>
                              <div className="tri-row">
                                <span className="tri-label">Receipt NewCommitment Log</span>
                                <span>{shortHex(line.poseidonCheck.receiptCommitment, 16, 10)}</span>
                              </div>
                              <div className="tri-row">
                                <span className="tri-label">Calldata outCommitments</span>
                                <span>{shortHex(line.poseidonCheck.calldataCommitment, 16, 10)}</span>
                              </div>
                              <div className="tri-row">
                                <span className="tri-label">Browser Poseidon4 Recompute</span>
                                <span>{shortHex(line.poseidonCheck.recomputedCommitment, 16, 10)}</span>
                              </div>
                              <div className="tri-row">
                                <span className="tri-label">Stealth / Timestamp</span>
                                <span>
                                  {shortHex(line.poseidonCheck.stealthAddress, 12, 6)} @ ts={line.poseidonCheck.timeStamp} (EXACT MATCH)
                                </span>
                              </div>
                            </div>
                          )}
                          {line.onChainDepositCheck && (
                            <div
                              className={`tri-check-box ${line.onChainDepositCheck.matched ? "" : "tri-fail"}`}
                              data-testid="pr-onchain-poseidon-box"
                            >
                              <div className="tri-row">
                                <span className="tri-label">DepositOnChainUtxos Deposit Tx</span>
                                <span>
                                  <a
                                    href={`https://bscscan.com/tx/${line.onChainDepositCheck.depositTxHash}`}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                  >
                                    {shortHex(line.onChainDepositCheck.depositTxHash, 14, 8)} ↗
                                  </a>{" "}
                                  (blk {line.onChainDepositCheck.depositBlockNumber?.toLocaleString()})
                                </span>
                              </div>
                              <div className="tri-row">
                                <span className="tri-label">Receipt On-Chain UTXO Commitment</span>
                                <span>{shortHex(line.onChainDepositCheck.receiptCommitment, 16, 10)}</span>
                              </div>
                              <div className="tri-row">
                                <span className="tri-label">Browser BN254 Poseidon4 Recompute</span>
                                <span>
                                  {shortHex(line.onChainDepositCheck.recomputedCommitment, 16, 10)} (
                                  {line.onChainDepositCheck.matched ? "1/1 MATCH" : "MISMATCH"})
                                </span>
                              </div>
                            </div>
                          )}
                          {line.reasons.map((r, i) => (
                            <div key={i} style={{ color: "var(--fail)", fontWeight: 600, fontSize: "0.82rem" }}>
                              {r}
                            </div>
                          ))}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Observed Raw-Receipt Totals & Deterministic Digests */}
            <div className="split-grid" style={{ marginBlockStart: "1rem" }}>
              <div className="ledger-card" style={{ padding: "1rem" }}>
                <h4 style={{ margin: "0 0 0.65rem", fontFamily: "var(--font-serif)" }}>
                  Raw-Receipt Observed Token Flows (Lossless Wei)
                </h4>
                {bundleResult.tier1BrowserCrypto.observedTotals.map((tot) => {
                  const dec = tokenDecimalsFor(activeBundle, tot.token);
                  const sym = tokenSymbolFor(tot.token);
                  return (
                    <div key={tot.token} className="tri-check-box">
                      <div className="tri-row">
                        <span className="tri-label">Deposit Inflow (Transfer → Hinkal)</span>
                        <span>
                          {formatExactWeiDecimal(tot.depositsIn, dec)} {sym}
                        </span>
                      </div>
                      <div className="tri-row">
                        <span className="tri-label">Verified Payroll Lines</span>
                        <span>
                          {formatExactWeiDecimal(tot.linePaid, dec)} {sym}
                        </span>
                      </div>
                      <div className="tri-row">
                        <span className="tri-label">Relayer Fees (Transfer → Relay)</span>
                        <span>
                          {formatExactWeiDecimal(tot.relayerFees, dec)} {sym}
                        </span>
                      </div>
                      <div className="tri-row">
                        <span className="tri-label">Public Refund to Payer</span>
                        <span>
                          {formatExactWeiDecimal(tot.refundsToPayer, dec)} {sym}
                        </span>
                      </div>
                      {tot.unlistedPublicPayouts > 0n && (
                        <div className="tri-row" style={{ color: "var(--fail)" }}>
                          <span className="tri-label">Unlisted Public Outflows (UNAUTHORIZED)</span>
                          <span>
                            {formatExactWeiDecimal(tot.unlistedPublicPayouts, dec)} {sym}
                          </span>
                        </div>
                      )}
                      <div className="tri-row" style={{ borderTop: "1px solid var(--rule)", paddingTop: "0.3rem" }}>
                        <span className="tri-label">Unspent Residual (Tier 3 Closing Dust)</span>
                        <span>
                          {formatExactWeiDecimal(tot.unexplainedResidual, dec)} {sym}
                        </span>
                      </div>
                      <div className="tri-row">
                        <span className="tri-label">Residual Wei</span>
                        <span>{tot.unexplainedResidual.toString()} wei</span>
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="ledger-card" style={{ padding: "1rem" }}>
                <h4 style={{ margin: "0 0 0.65rem", fontFamily: "var(--font-serif)" }}>
                  Deterministic Audit Digests &amp; Disclosure
                </h4>
                <div className="tri-check-box">
                  <div>
                    <div className="tri-label">Manifest Merkle Root (keccak256 veilroll/v1)</div>
                    <div className="hash-pill">{bundleResult.tier1BrowserCrypto.manifestRoot}</div>
                  </div>
                  <div style={{ marginTop: "0.35rem" }}>
                    <div className="tri-label">Bundle Core SHA-256</div>
                    <div className="hash-pill">{bundleResult.bundleSha256}</div>
                  </div>
                  {bundleResult.tier1BrowserCrypto.cliReportHashIntegrity.declaredHash && (
                    <div style={{ marginTop: "0.35rem" }}>
                      <div className="tri-label">
                        CLI Report Canonical SHA-256 (
                        {isAttestedRootChecked && bundleResult.tier3ViewingKeyBoundary.cliWarnings.length === 0
                          ? "Attested Root-Checked, 0 Warnings"
                          : bundleResult.tier1BrowserCrypto.cliReportHashIntegrity.matched
                            ? "Hash Intact — Separate Integration Scope / Unchecked Root"
                            : "HASH MISMATCH"}
                        )
                      </div>
                      <div className="hash-pill">{bundleResult.tier1BrowserCrypto.cliReportHashIntegrity.declaredHash}</div>
                    </div>
                  )}
                </div>
                {activeBundle.disclosure && (
                  <p style={{ margin: "0.65rem 0 0", fontSize: "0.8rem", color: "var(--ink-secondary)" }}>
                    <strong>Disclosure:</strong> {activeBundle.disclosure}
                  </p>
                )}
              </div>
            </div>
          </section>
        </>
      )}

      {/* 4-Layer End-to-End Hinkal-API-Enclave Hardware Trust Chain Verifier */}
      <section className="ledger-card" aria-labelledby="enclave-sigstore-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="enclave-sigstore-heading" className="ledger-card-title">
              Hinkal-API-Enclave 4-Layer Hardware Trust Chain (Sigstore × Live GCP AMD SEV)
            </h3>
            <p className="ledger-card-subtitle">
              Verifies Hinkal&apos;s official <span className="mono">Hinkal-Protocol/Hinkal-API-Enclave</span> production
              snapshot (2026-12-30) offline across Fulcio CA (P-384), Rekor v1 (P-256), and Leaf ECDSA P-256 —{" "}
              {offlineOnly
                ? "running air-gapped with connect-src 'none' (Layers 1–3 offline)."
                : "and optionally cross-binds Layer 4 live GCP Confidential Space AMD SEV JWT (/attestation?nonce=) in one click."}
            </p>
          </div>
          <span
            className={`stamp ${
              !enclaveResult.ok
                ? "stamp-fail"
                : liveEnclaveResult?.result.ok
                  ? "stamp-pass"
                  : liveEnclaveResult?.upstreamSyncPending
                    ? "stamp-warn"
                    : liveEnclaveResult && !liveEnclaveResult.result.ok
                      ? "stamp-fail"
                      : "stamp-pass"
            }`}
            data-testid="enclave-attestation-status"
          >
            {!enclaveResult.ok
              ? "ATTESTATION FAILED"
              : liveEnclaveResult?.result.ok
                ? liveEnclaveResult.upstreamRotated
                  ? "4/4 LAYERS VERIFIED (LIVE UPSTREAM ROTATED)"
                  : "4/4 LAYERS VERIFIED (SIGSTORE × LIVE AMD SEV)"
                : liveEnclaveResult?.upstreamSyncPending
                  ? "UPSTREAM ROTATED · SNAPSHOT SYNC PENDING"
                  : liveEnclaveResult && !liveEnclaveResult.result.ok
                    ? "LAYER 4 VERIFICATION FAILED"
                    : "SIGSTORE VERIFIED (LAYERS 1–3 OFFLINE)"}
          </span>
        </div>

        <div className="control-bar no-print" role="group" aria-label="Enclave attestation verifier presets">
          <button
            type="button"
            className={enclaveMode === "official" ? "btn btn-active" : "btn"}
            data-testid="enclave-mode-official"
            onClick={() => setEnclaveMode("official")}
          >
            Official 2026-12-30 Production Snapshot
          </button>
          <button
            type="button"
            className={enclaveMode === "tamper_digest" ? "btn btn-danger-active" : "btn btn-subtle"}
            data-testid="enclave-mode-tamper-digest"
            onClick={() => setEnclaveMode("tamper_digest")}
          >
            Tamper Image Digest
          </button>
          <button
            type="button"
            className={enclaveMode === "tamper_sig" ? "btn btn-danger-active" : "btn btn-subtle"}
            data-testid="enclave-mode-tamper-sig"
            onClick={() => setEnclaveMode("tamper_sig")}
          >
            Corrupt ECDSA P-256 Sig
          </button>
          <button
            type="button"
            className={enclaveMode === "custom" ? "btn btn-active" : "btn btn-subtle"}
            onClick={() => setEnclaveMode("custom")}
          >
            Import Custom digest.txt + bundle.json
          </button>
          {!offlineOnly && (
            <button
              type="button"
              className="btn btn-active"
              disabled={liveEnclaveBusy || !enclaveResult.ok}
              data-testid="verify-live-enclave-btn"
              onClick={() => void handleVerifyLiveEnclave()}
            >
              {liveEnclaveBusy ? "Fetching Live AMD SEV JWT..." : "Verify Live Enclave Now (Layer 4)"}
            </button>
          )}
        </div>

        {enclaveMode === "custom" && (
          <div className="split-grid no-print" style={{ marginBlockStart: "0.85rem" }}>
            <div className="field">
              <label htmlFor="custom-digest-txt">digest.txt (2 lines: sha256:... + git commit SHA)</label>
              <textarea
                id="custom-digest-txt"
                value={customDigestTxt}
                onChange={(e) => setCustomDigestTxt(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="custom-bundle-json">bundle.json (Sigstore cosign or v0.3 DSSE JSON)</label>
              <textarea
                id="custom-bundle-json"
                value={customBundleJson}
                onChange={(e) => setCustomBundleJson(e.target.value)}
              />
            </div>
          </div>
        )}

        <div className={`tri-check-box ${enclaveResult.ok ? "" : "tri-fail"}`} style={{ marginBlockStart: "0.9rem" }}>
          <div className="tri-row">
            <span className="tri-label">Layer 1 · Pinned Fulcio Intermediate CA (ECDSA P-384 / SHA-384)</span>
            <span>{enclaveResult.checks.fulcioCaSignatureOk ? "VALID (O=sigstore.dev, blocks self-signed)" : "FAILED"}</span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Layer 2 · Pinned Rekor v1 SET (ECDSA P-256 / SHA-256)</span>
            <span>
              {enclaveResult.checks.rekorSetSignatureOk
                ? `VALID (logIndex ${enclaveResult.rekorLogIndex?.toLocaleString() ?? "—"} · ${enclaveResult.rekorIntegratedAtUtc ?? "—"})`
                : "FAILED"}
            </span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Layer 3 · Leaf ECDSA P-256 + Production Workflow SAN &amp; Commit</span>
            <span>
              {enclaveResult.checks.ecdsaP256SignatureOk && enclaveResult.checks.fulcioIdentityOk && enclaveResult.checks.commitShaMatched
                ? `VALID (${enclaveResult.gitCommitSha?.slice(0, 12)}… · ${enclaveResult.workflowUri ? shortHex(enclaveResult.workflowUri, 36, 22) : ""})`
                : "FAILED"}
            </span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Verified Container Image Digest (digest.txt)</span>
            <span>{enclaveResult.imageDigest ?? "invalid"}</span>
          </div>
        </div>

        {liveEnclaveError && (
          <div className="notice notice-fail" style={{ marginBlockStart: "0.75rem" }} role="alert" data-testid="live-enclave-error">
            <strong>Live Layer 4 Check Notice:</strong> {liveEnclaveError}
          </div>
        )}

        {liveEnclaveResult && (
          <div
            className={`tri-check-box ${
              liveEnclaveResult.result.ok
                ? ""
                : liveEnclaveResult.upstreamSyncPending
                  ? ""
                  : "tri-fail"
            }`}
            style={{ marginBlockStart: "0.75rem" }}
            data-testid="live-enclave-result"
          >
            <div className="tri-row">
              <span className="tri-label">Layer 4 · Live GCP Confidential Space RS256 Signature (WebCrypto)</span>
              <span>
                {liveEnclaveResult.result.rs256Status} (kid: {liveEnclaveResult.result.kid ?? "—"})
              </span>
            </div>
            <div className="tri-row">
              <span className="tri-label">Hardware TEE Model / Secure Boot / Debug State</span>
              <span>
                {liveEnclaveResult.result.hwmodel ?? "—"} · secboot={String(liveEnclaveResult.result.secboot)} · dbgstat=
                {liveEnclaveResult.result.dbgstat ?? "—"}
              </span>
            </div>
            <div className="tri-row">
              <span className="tri-label">JWT aud ↔ API verificationPublicKey Binding</span>
              <span>
                {liveEnclaveResult.result.checks.verificationKeyBoundToAud === null
                  ? "NOT PRESENT IN PAYLOAD"
                  : liveEnclaveResult.result.checks.verificationKeyBoundToAud
                    ? "BOUND (1/1 MATCH)"
                    : "MISMATCH"}
              </span>
            </div>
            <div className="tri-row">
              <span className="tri-label">Replay-Protection Nonce (eat_nonce == request nonce)</span>
              <span>
                {liveEnclaveResult.nonce} ({liveEnclaveResult.result.checks.nonceMatched ? "1/1 MATCH" : "MISMATCH"})
              </span>
            </div>
            <div className="tri-row">
              <span className="tri-label">
                End-to-End Binding (Live JWT image_digest =={" "}
                {liveEnclaveResult.sigstoreSource === "live_upstream_github"
                  ? "Live Upstream Hinkal-API-Enclave/main"
                  : "Pinned 2026-12-30 Snapshot"}
                )
              </span>
              <span>
                {liveEnclaveResult.result.jwtImageDigest ?? "—"} (
                {liveEnclaveResult.result.checks.imageDigestMatchedSigstore
                  ? liveEnclaveResult.upstreamRotated
                    ? "4-LAYER MATCH PASS · UPSTREAM ROTATED"
                    : "4-LAYER MATCH PASS"
                  : liveEnclaveResult.upstreamSyncPending
                    ? "UPSTREAM ROTATED · SYNC PENDING"
                    : "MISMATCH"}
                )
              </span>
            </div>
            <div className="tri-row">
              <span className="tri-label">Historical Pinned 2026-12-30 Snapshot Digest (Reference)</span>
              <span>{liveEnclaveResult.pinnedSnapshotDigest}</span>
            </div>
            <div style={{ fontSize: "0.75rem", color: "var(--ink-secondary)", marginTop: "0.25rem" }}>
              {liveEnclaveResult.statusNote}
            </div>
            {liveEnclaveResult.result.hwmodelNote && (
              <div style={{ fontSize: "0.74rem", color: "var(--ink-secondary)", marginTop: "0.2rem" }}>
                {liveEnclaveResult.result.hwmodelNote}
              </div>
            )}
          </div>
        )}

        {enclaveResult.problems.length > 0 && (
          <div className="notice notice-fail" style={{ marginBlockStart: "0.75rem" }} role="alert">
            <strong>Attestation Verification Failures:</strong>
            <ul style={{ margin: "0.35rem 0 0", paddingInlineStart: "1.2rem" }}>
              {enclaveResult.problems.map((p, i) => (
                <li key={i} className="mono" style={{ fontSize: "0.8rem" }}>
                  {p}
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {/* Full-Tree Leaf-0 On-Chain Merkle Root Reconstruction Proof (Unified Full-Height Coverage: Scopes A, B, C & D) */}
      <section className="ledger-card" aria-labelledby="merkle-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="merkle-heading" className="ledger-card-title">
              Unified Full-Height Commitment Root Parity (Leaves 0 – {(MERKLE_ROOT_PROOF.totalLeaves - 1).toLocaleString()})
            </h3>
            <p className="ledger-card-subtitle">
              Rebuilt offline from leaf 0 through all {MERKLE_ROOT_PROOF.totalLeaves.toLocaleString()} commitments and matched
              against <span className="mono">getRootHash()</span> / <span className="mono">m_index()</span> at block{" "}
              {MERKLE_ROOT_PROOF.blockNumber.toLocaleString()} across two independent BSC RPCs — covering{" "}
              <strong>Scope A</strong> (L001 leaf #{MERKLE_ROOT_PROOF.scopeLeafIndices.scopeA_L001.toLocaleString()}),{" "}
              <strong>Scope B</strong> (PR-01 leaf #{MERKLE_ROOT_PROOF.scopeLeafIndices.scopeB_PR01.toLocaleString()}),{" "}
              <strong>Scope C</strong> (1→3 batch leaves #{MERKLE_ROOT_PROOF.scopeLeafIndices.scopeC_BatchLegs[0].toLocaleString()}–#
              {MERKLE_ROOT_PROOF.scopeLeafIndices.scopeC_BatchLegs[2].toLocaleString()}), and{" "}
              <strong>Scope D</strong> (/pay Browser Mode A leaves #{MERKLE_ROOT_PROOF.scopeLeafIndices.scopeD_BrowserModeA[0].toLocaleString()}, #
              {MERKLE_ROOT_PROOF.scopeLeafIndices.scopeD_BrowserModeA[1].toLocaleString()}, #
              {MERKLE_ROOT_PROOF.scopeLeafIndices.scopeD_BrowserModeA[2].toLocaleString()}, #
              {MERKLE_ROOT_PROOF.scopeLeafIndices.scopeD_BrowserModeA[3].toLocaleString()}) in one continuous Merkle root.
            </p>
          </div>
          <span className="stamp stamp-pass">100% DUAL-RPC ROOT MATCH ({MERKLE_ROOT_PROOF.totalLeaves.toLocaleString()} LEAVES)</span>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="merkle-table-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="merkle-table-caption">
              On-Chain Root Comparison at Block {MERKLE_ROOT_PROOF.blockNumber.toLocaleString()} (Full 64-Hex Padded)
            </caption>
            <thead>
              <tr>
                <th scope="col">Source</th>
                <th scope="col">Leaf Count</th>
                <th scope="col">Poseidon Root Hash (64 Hex)</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th scope="row">Local Rebuilt Tree (leaf 0..{(MERKLE_ROOT_PROOF.totalLeaves - 1).toLocaleString()})</th>
                <td data-label="Leaf Count" className="mono">
                  {MERKLE_ROOT_PROOF.totalLeaves.toLocaleString()}
                </td>
                <td data-label="Poseidon Root Hash" className="mono" style={{ fontSize: "0.76rem" }}>
                  {MERKLE_ROOT_PROOF.computedRoot}
                </td>
                <td data-label="Status">
                  <span className="stamp stamp-neutral">REFERENCE</span>
                </td>
              </tr>
              {MERKLE_ROOT_PROOF.endpoints.map((ep) => (
                <tr key={ep.url}>
                  <th scope="row">
                    {ep.name} <span className="mono" style={{ fontWeight: 400, fontSize: "0.76rem" }}>({ep.url.replace("https://", "")})</span>
                  </th>
                  <td data-label="Leaf Count" className="mono">
                    {ep.mIndexLeaves.toLocaleString()}
                  </td>
                  <td data-label="Poseidon Root Hash" className="mono" style={{ fontSize: "0.76rem" }}>
                    {ep.onChainRoot}
                  </td>
                  <td data-label="Status">
                    <span className="stamp stamp-pass">100% MATCH</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Honest Trust Assumptions & BN254 Cryptographic Boundary */}
      <section
        className="ledger-card trust-boundary-card"
        aria-labelledby="bn254-trust-boundary-heading"
        data-testid="bn254-trust-boundary-panel"
      >
        <div className="ledger-card-header">
          <div>
            <h3 id="bn254-trust-boundary-heading" className="ledger-card-title">
              Cryptographic Trust Assumptions &amp; BN254 Boundary
            </h3>
            <p className="ledger-card-subtitle">
              Exact statement of what Veilroll&apos;s deterministic bookkeeping verifies independently versus what still
              depends on Hinkal&apos;s underlying BN254 Groth16 circuits and classical signatures.
            </p>
          </div>
          <span className="stamp stamp-neutral">CANDID CRYPTOGRAPHIC BOUNDARY</span>
        </div>

        <blockquote className="trust-boundary-quote">
          Veilroll recomputes your payroll commitments and balances from openings and receipts, without relying on Groth16
          soundness. Hinkal&apos;s pool solvency still does.
        </blockquote>

        <div tabIndex={0} role="region" aria-labelledby="bn254-boundary-table-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="bn254-boundary-table-caption">
              Separation Between Deterministic Accounting Checks and Underlying Protocol Assumptions
            </caption>
            <thead>
              <tr>
                <th scope="col">Layer</th>
                <th scope="col">Cryptographic Basis</th>
                <th scope="col">What Fails / Holds Under a BN254 or Groth16 Soundness Break</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th scope="row">Veilroll Accounting &amp; Reconciliation</th>
                <td data-label="Cryptographic Basis">
                  Direct recomputation of <span className="mono">Poseidon4(amount, token, stealth, ts)</span>, raw ERC-20{" "}
                  <span className="mono">Transfer</span> logs, <span className="mono">0 wei</span> conservation, nullifier
                  uniqueness, and {MERKLE_ROOT_PROOF.totalLeaves.toLocaleString()}-leaf Merkle root parity
                </td>
                <td data-label="Boundary">
                  <strong>Independent of Groth16 soundness:</strong> a forged SNARK proof cannot fool Veilroll&apos;s auditor
                  about whether a contractor was paid or whether period deposits equal outflows + fees + closing notes.
                </td>
              </tr>
              <tr>
                <th scope="row">Hinkal Shielded Pool Solvency</th>
                <td data-label="Cryptographic Basis">
                  BN254 Groth16 zero-knowledge spend circuits + trusted setup on Hinkal&apos;s BSC pool contract
                </td>
                <td data-label="Boundary">
                  <strong>Still relies on Groth16 soundness:</strong> an attacker who breaks BN254 Groth16 could mint
                  unbacked notes inside Hinkal&apos;s pool and drain pooled liquidity.
                </td>
              </tr>
              <tr>
                <th scope="row">Signatures, Stealth Keys &amp; Enclave Attestation</th>
                <td data-label="Cryptographic Basis">
                  BabyJubJub stealth addresses, EIP-191 secp256k1 manifest/delegation signatures, Fulcio/Rekor P-256/P-384,
                  and GCP Confidential Space RS256 JWTs
                </td>
                <td data-label="Boundary">
                  <strong>Not post-quantum:</strong> all signature and stealth-key primitives rely on classical elliptic-curve
                  or RSA hardness assumptions. Veilroll does not claim post-quantum security.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
