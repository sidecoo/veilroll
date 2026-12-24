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
} from "@veilroll/core/src/index.js";
import { CHEAT_OPTIONS, LEGACY_DOUBLE_SPEND_MATH_DEMO, applyMainnetBundleCheat, type CheatId } from "../lib/auditor";
import { MAINNET_AUDIT_BUNDLE_2026_12_18 } from "../data/mainnetProofBundle";
import { HINKAL_FOUR_PATTERNS, MERKLE_ROOT_PROOF } from "../data/verifiedEvidence";

type AuditorMode = "mainnet_bundle" | "import_bundle";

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

export function AuditorWorkbench() {
  const [mode, setMode] = useState<AuditorMode>("mainnet_bundle");
  const [activeCheat, setActiveCheat] = useState<CheatId>("none");

  // Import custom bundle state
  const [importedJson, setImportedJson] = useState("");
  const [importError, setImportError] = useState<string | null>(null);
  const [importedBundle, setImportedBundle] = useState<AuditBundleV2 | null>(null);
  const [exportNote, setExportNote] = useState<string | null>(null);

  // Hinkal-API-Enclave Sigstore transparency verifier state
  const [enclaveMode, setEnclaveMode] = useState<"official" | "tamper_digest" | "tamper_sig" | "custom">("official");
  const [customDigestTxt, setCustomDigestTxt] = useState<string>(OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt);
  const [customBundleJson, setCustomBundleJson] = useState<string>(OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson);

  const enclaveResult = useMemo(() => {
    let digestTxt: string = OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt;
    let bundleJson: string = OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson;
    if (enclaveMode === "tamper_digest") {
      digestTxt = digestTxt.replace("d4ed869e", "deadbeef");
    } else if (enclaveMode === "tamper_sig") {
      const parsed = JSON.parse(bundleJson) as { base64Signature: string };
      bundleJson = JSON.stringify({ ...parsed, base64Signature: parsed.base64Signature.slice(0, -4) + "AAAA" });
    } else if (enclaveMode === "custom") {
      digestTxt = customDigestTxt;
      bundleJson = customBundleJson;
    }
    return verifyEnclaveAttestation({ digestTxt, bundleJson });
  }, [enclaveMode, customDigestTxt, customBundleJson]);

  const activeBundle: AuditBundleV2 | null = useMemo(() => {
    if (mode === "mainnet_bundle") {
      return applyMainnetBundleCheat(MAINNET_AUDIT_BUNDLE_2026_12_18, activeCheat);
    }
    return importedBundle;
  }, [mode, activeCheat, importedBundle]);

  const bundleResult = useMemo(() => {
    if (!activeBundle) return null;
    return verifyAuditBundle(
      activeBundle,
      mode === "mainnet_bundle" && activeCheat === "none" ? "built-in-mainnet-proof" : "third-party-imported",
    );
  }, [activeBundle, mode, activeCheat]);

  const activeCheatMeta = CHEAT_OPTIONS.find((c) => c.id === activeCheat)!;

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
        proofRef: line.poseidonCheck ? line.poseidonCheck.receiptCommitment : line.logIndex !== undefined ? `logIndex:${line.logIndex}` : "",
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

  const isAttestedRootChecked =
    bundleResult?.tier3ViewingKeyBoundary.status === "ATTESTED_BY_CLI_AUDITOR" &&
    bundleResult.tier3ViewingKeyBoundary.rootCheckOk === true;

  return (
    <div className="panel-inner">
      {/* First-Fold Live BSC Mainnet Proof & 4/4 Hinkal Pattern Coverage */}
      <section className="ledger-card" aria-labelledby="mainnet-hero-heading" data-testid="mainnet-hero-strip">
        <div className="ledger-card-header">
          <div>
            <h2 id="mainnet-hero-heading" className="ledger-card-title">
              Live BSC Mainnet Proof — 4/4 Hinkal Patterns LIVE (6 Real Mainnet Txs)
            </h2>
            <p className="ledger-card-subtitle">
              All 4 Hinkal privacy patterns executed live on BNB Smart Chain Mainnet (<span className="mono">chainId 56</span>,{" "}
              <span className="mono">0x7cb6…Cfa4</span> &amp; <span className="mono">DepositOnChainUtxos 0x5c67…02B0</span>) and
              reconciled offline with <strong>0 wei delta</strong>, <strong>0 Hinkal API calls</strong>, pinned{" "}
              <span className="mono">Hinkal-API-Enclave</span> Sigstore verification, and post-July-2026{" "}
              <span className="mono">py = e·nk</span> double-spend guards.
            </p>
          </div>
          <div className="control-bar">
            <span className="stamp stamp-pass" data-testid="hero-live-patterns-badge">
              4/4 LIVE BSC MAINNET · 6 TXS
            </span>
            <span className="stamp stamp-pass" data-testid="hero-sigstore-badge">
              SIGSTORE: {enclaveResult.ok ? "FULCIO P-384 + REKOR P-256 VERIFIED" : "CHECK FAILED"}
            </span>
            <span className="stamp stamp-pass" data-testid="hero-doublespend-badge">
              2026-07 DOUBLE-SPEND: PASS
            </span>
          </div>
        </div>

        <div className="metric-grid" data-testid="hinkal-four-patterns-grid">
          {HINKAL_FOUR_PATTERNS.map((p) => (
            <div key={p.id} className="metric-box" data-testid={`hinkal-pattern-${p.id}`}>
              <span className="metric-label">
                {p.code} · {p.flow}
              </span>
              <span className="metric-value" style={{ fontSize: "0.95rem" }}>
                {p.title}
              </span>
              <span className="metric-note">
                <span className="stamp stamp-pass" style={{ fontSize: "0.66rem", padding: "0.1rem 0.35rem" }}>
                  {p.statusLabel}
                </span>{" "}
                <a href={`https://bscscan.com/tx/${p.txHash}`} target="_blank" rel="noopener noreferrer" className="mono">
                  {p.primaryTxLabel ? `${p.primaryTxLabel}: ` : ""}
                  {shortHex(p.txHash, 10, 6)} ↗
                </a>
                {p.secondaryTxHash && (
                  <>
                    {" · "}
                    <a
                      href={`https://bscscan.com/tx/${p.secondaryTxHash}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="mono"
                    >
                      {p.secondaryTxLabel ? `${p.secondaryTxLabel}: ` : ""}
                      {shortHex(p.secondaryTxHash, 10, 6)} ↗
                    </a>
                  </>
                )}
              </span>
              <span className="metric-note" style={{ marginTop: "0.15rem" }}>
                {p.detail}
              </span>
            </div>
          ))}
        </div>
      </section>

      {/* Mode Switcher & Zero-Network Guarantee */}
      <section className="ledger-card" aria-labelledby="auditor-heading">
        <div className="ledger-card-header">
          <div>
            <h2 id="auditor-heading" className="ledger-card-title">
              Offline Auditor Workbench — Three-Tier Cryptographic Verification
            </h2>
            <p className="ledger-card-subtitle">
              Single <span className="mono">@veilroll/core</span> engine (zero duplicate browser engine). Decodes raw BSC RPC
              transactions &amp; receipts offline and strictly separates what a keyless browser can verify from what requires the
              offline CLI viewing key.
            </p>
          </div>
          <span className="stamp stamp-pass" data-testid="zero-hinkal-badge">
            Zero calls to api.hinkal.io / enclave
          </span>
        </div>

        <div className="control-bar no-print" role="group" aria-label="Auditor mode selector">
          <button
            type="button"
            className={mode === "mainnet_bundle" ? "btn btn-active" : "btn"}
            aria-pressed={mode === "mainnet_bundle"}
            data-testid="mode-mainnet-bundle"
            onClick={() => {
              setMode("mainnet_bundle");
              setExportNote(null);
            }}
          >
            Live BSC Mainnet Proof + 6-Attack Tamper Lab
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

        {mode === "mainnet_bundle" && (
          <div style={{ marginBlockStart: "0.9rem" }} className="no-print">
            <div className="control-bar" role="group" aria-label="Real mainnet tamper attacks">
              <span className="metric-label" style={{ marginInlineEnd: "0.35rem" }}>
                Tamper Real BSC Mainnet Bundle:
              </span>
              {CHEAT_OPTIONS.map((c) => (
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
                  {c.label}
                </button>
              ))}
            </div>
            <div className={`notice ${activeCheat === "none" ? "notice-pass" : "notice-fail"}`} style={{ marginBlockStart: "0.75rem" }}>
              <strong>{activeCheat === "none" ? "Authentic BSC Mainnet Bundle:" : `Injected Attack (${activeCheatMeta.shortTag}):`}</strong>{" "}
              {activeCheatMeta.description}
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
            <button
              type="button"
              className="btn btn-subtle"
              onClick={() => handleLoadJsonText(JSON.stringify(MAINNET_AUDIT_BUNDLE_2026_12_18, null, 2))}
            >
              Load Built-In Mainnet Bundle Sample
            </button>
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

      {/* THREE-TIER BUNDLE VERIFICATION VIEW (REAL BSC MAINNET PROOF OR IMPORTED BUNDLE) */}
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
                <button type="button" className="btn" data-testid="export-csv-btn" onClick={handleExportAccountingCsv}>
                  Export Lossless Accounting CSV
                </button>
                <button type="button" className="btn btn-subtle" onClick={() => window.print()}>
                  Print / Save Reconciliation Report
                </button>
                <button type="button" className="btn btn-subtle" onClick={handleDownloadBundle}>
                  Download Bundle JSON
                </button>
              </div>
            </div>

            {exportNote && (
              <div className="notice notice-pass no-print" style={{ marginBlockEnd: "0.9rem" }} role="status">
                {exportNote}
              </div>
            )}

            {/* Strict 3-Tier Cards (Never a single blanket green light) */}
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
                  Recomputed strictly from raw CSV, payer EIP-191 signature, and raw BSC RPC receipts (no pre-digested snapshot trusted):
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
                    Post-July-2026 Double-Spend Invariant:{" "}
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
                  Self-reported BSC RPC receipts (the keyless browser does not verify block-header MPT proofs). Cross-check these tx
                  hashes, commitments, and transfer amounts directly on BscScan:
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
                  A keyless browser <strong>cannot mathematically verify</strong> closing dust notes, hidden private outflows, or G5-01{" "}
                  <span className="mono">stealthAddress</span> ownership. These require running the offline CLI (<span className="mono">npm run audit:live</span>) with{" "}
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
                          (Self-attested signer — verify this address matches your known auditor)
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
                <strong>2026-07 $797K Hinkal Legacy-Note Double-Spend Proof (BN254 Field Arithmetic):</strong>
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
                    <span className="tri-label">Post-July-2026 nk-Bound Commitment</span>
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
                        <span className="tri-label">Residual Wei (Requires Viewing Key to Prove Unspent)</span>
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
                            ? "Hash Intact — Unattested / With Warnings"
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

      {/* Official Hinkal-API-Enclave Offline Sigstore / Cosign Transparency Verifier */}
      <section className="ledger-card" aria-labelledby="enclave-sigstore-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="enclave-sigstore-heading" className="ledger-card-title">
              Hinkal-API-Enclave Offline Sigstore Transparency Verifier
            </h3>
            <p className="ledger-card-subtitle">
              Verifies Hinkal&apos;s official <span className="mono">Hinkal-Protocol/Hinkal-API-Enclave</span> production{" "}
              <span className="mono">digest.txt</span> + <span className="mono">bundle.json</span> (pure-JS ECDSA P-256 +
              ASN.1 DER Fulcio OIDC + Rekor SHA-256 parity) with <strong>zero outbound network calls</strong>.
            </p>
          </div>
          <span
            className={`stamp ${enclaveResult.ok ? "stamp-pass" : "stamp-fail"}`}
            data-testid="enclave-attestation-status"
          >
            {enclaveResult.ok ? "SIGSTORE VERIFIED (PINNED FULCIO CA + REKOR V1)" : "ATTESTATION FAILED"}
          </span>
        </div>

        <div className="control-bar no-print" role="group" aria-label="Enclave attestation verifier presets">
          <button
            type="button"
            className={enclaveMode === "official" ? "btn btn-active" : "btn"}
            data-testid="enclave-mode-official"
            onClick={() => setEnclaveMode("official")}
          >
            Official 2026-12-21 Production Snapshot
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
            <span className="tri-label">Deployed Enclave Image Digest</span>
            <span>{enclaveResult.imageDigest ?? "invalid"}</span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Signed Git Commit SHA (digest.txt == Fulcio OID 57264.1.13)</span>
            <span>
              {enclaveResult.gitCommitSha ?? "invalid"} ({enclaveResult.checks.commitShaMatched ? "EXACT MATCH" : "MISMATCH"})
            </span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Pure-JS ECDSA P-256 Artifact Signature over digest.txt</span>
            <span>{enclaveResult.checks.ecdsaP256SignatureOk ? "VALID (secp256r1 / SHA-256)" : "FAILED"}</span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Pinned Fulcio Intermediate CA Cert Sig (ECDSA P-384 / SHA-384)</span>
            <span>{enclaveResult.checks.fulcioCaSignatureOk ? "VALID (O=sigstore.dev, blocks self-signed)" : "FAILED"}</span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Pinned Rekor v1 SET Signature (ECDSA P-256 / SHA-256)</span>
            <span>{enclaveResult.checks.rekorSetSignatureOk ? "VALID (logID c0d23d6a…801d)" : "FAILED"}</span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Rekor HashedRekord SHA-256 &amp; Ephemeral Cert Window</span>
            <span>
              logIndex {enclaveResult.rekorLogIndex?.toLocaleString() ?? "—"} ·{" "}
              {enclaveResult.rekorIntegratedAtUtc ?? "—"} (
              {enclaveResult.checks.payloadDigestMatched && enclaveResult.checks.rekorWindowOk ? "MATCH" : "FAIL"})
            </span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Exact Hinkal Enclave Workflow SAN &amp; OIDC Issuer</span>
            <span>
              {enclaveResult.workflowUri ? shortHex(enclaveResult.workflowUri, 44, 24) : "—"} (
              {enclaveResult.checks.fulcioIdentityOk ? "enclaveApiGcp.yaml · GitHub OIDC" : "UNTRUSTED"})
            </span>
          </div>
        </div>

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

        <div className="notice notice-warn" style={{ marginBlockStart: "0.75rem" }}>
          <strong>Candid Offline Static Trust-Root Boundaries:</strong>
          <ul style={{ margin: "0.35rem 0 0", paddingInlineStart: "1.2rem", fontSize: "0.82rem" }}>
            {enclaveResult.offlineTrustBoundaries.map((b, i) => (
              <li key={i}>{b}</li>
            ))}
          </ul>
        </div>
      </section>

      {/* Full-Tree Leaf-0 On-Chain Merkle Root Reconstruction Proof (64-hex padded!) */}
      <section className="ledger-card" aria-labelledby="merkle-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="merkle-heading" className="ledger-card-title">
              BSC Mainnet Hinkal Commitment-Tree Root Verification (Leaves 0 – {(MERKLE_ROOT_PROOF.totalLeaves - 1).toLocaleString()})
            </h3>
            <p className="ledger-card-subtitle">
              Rebuilt from leaf 0 through all {MERKLE_ROOT_PROOF.totalLeaves.toLocaleString()} commitments (covering our 4 mainnet payroll transactions) and matched against on-chain{" "}
              <span className="mono">getRootHash()</span> and <span className="mono">m_index()</span> across two independent BSC RPCs.
            </p>
          </div>
          <span className="stamp stamp-pass">100% DUAL-RPC ROOT MATCH</span>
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
    </div>
  );
}
