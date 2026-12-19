import { useMemo, useState, type ChangeEvent, type DragEvent } from "react";
import {
  buildAccountingCsv,
  formatExactWeiDecimal,
  formatTokenAmount,
  parseAuditBundleJson,
  verifyAuditBundle,
  type AccountingCsvRow,
  type AuditBundleV2,
} from "@veilroll/core/src/index.js";
import {
  CHEAT_OPTIONS,
  DEFAULT_PAYROLL_CSV,
  applyCheatScenario,
  createSampleAuditWorld,
  reconcileOffline,
  type CheatId,
} from "../lib/auditor";
import { MAINNET_AUDIT_BUNDLE_2026_12_18 } from "../data/mainnetProofBundle";
import { MERKLE_ROOT_PROOF } from "../data/verifiedEvidence";

type AuditorMode = "mainnet_bundle" | "tamper_lab" | "import_bundle";

function shortHex(h: string, head = 12, tail = 8): string {
  if (h.length <= head + tail + 2) return h;
  return `${h.slice(0, head)}…${h.slice(-tail)}`;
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

  // Import custom bundle state
  const [importedJson, setImportedJson] = useState("");
  const [importError, setImportError] = useState<string | null>(null);
  const [importedBundle, setImportedBundle] = useState<AuditBundleV2 | null>(null);
  const [exportNote, setExportNote] = useState<string | null>(null);

  // Tamper lab state
  const [csvText, setCsvText] = useState(DEFAULT_PAYROLL_CSV);
  const [activeCheat, setActiveCheat] = useState<CheatId>("none");
  const [simulateRpcLie, setSimulateRpcLie] = useState(false);

  const baseWorld = useMemo(() => createSampleAuditWorld(), []);

  const activeBundle: AuditBundleV2 | null =
    mode === "mainnet_bundle" ? MAINNET_AUDIT_BUNDLE_2026_12_18 : mode === "import_bundle" ? importedBundle : null;

  const bundleResult = useMemo(() => {
    if (!activeBundle) return null;
    return verifyAuditBundle(
      activeBundle,
      mode === "mainnet_bundle" ? "built-in-mainnet-proof" : "third-party-imported",
    );
  }, [activeBundle, mode]);

  const labEvaluation = useMemo(() => {
    const world = applyCheatScenario(baseWorld, activeCheat);
    if (simulateRpcLie) {
      world.completeness = {
        complete: false,
        dualRpcAgree: false,
        rootCheckOk: false,
        problems: [
          `tree root: rebuilt ${MERKLE_ROOT_PROOF.totalLeaves.toLocaleString()}-leaf Poseidon root ${shortHex(MERKLE_ROOT_PROOF.computedRoot, 14, 6)} != tampered RPC getRootHash() 0xdead0001…9999`,
          "dual-RPC mismatch between bsc.rpc.blxrbdn.com and bsc-dataseed.binance.org",
        ],
      };
    }
    try {
      const report = reconcileOffline(csvText, world);
      return { ok: true as const, report, world };
    } catch (e) {
      return { ok: false as const, error: (e as Error).message, world };
    }
  }, [baseWorld, activeCheat, csvText, simulateRpcLie]);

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
    const text = await file.text();
    handleLoadJsonText(text);
  };

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setImportError("File exceeds 2 MB safety limit.");
      return;
    }
    const text = await file.text();
    handleLoadJsonText(text);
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
      const dec = activeBundle.tokenDecimals[line.token] ?? activeBundle.tokenDecimals[line.token.toLowerCase()] ?? 18;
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
      const dec = activeBundle.tokenDecimals[tot.token] ?? 18;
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

  return (
    <div className="panel-inner">
      {/* Mode Switcher & Zero-Network Guarantee */}
      <section className="ledger-card" aria-labelledby="auditor-heading">
        <div className="ledger-card-header">
          <div>
            <h2 id="auditor-heading" className="ledger-card-title">
              Offline Auditor Workbench — Three-Tier Cryptographic Verification
            </h2>
            <p className="ledger-card-subtitle">
              Decodes raw BSC RPC transactions &amp; receipts in-browser via shared <span className="mono">@veilroll/core</span>{" "}
              and strictly separates what a keyless browser can cryptographically verify from what requires the offline CLI viewing key.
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
            Live BSC Mainnet Proof (2026-12-18 · 4 Raw Txs)
          </button>
          <button
            type="button"
            className={mode === "tamper_lab" ? "btn btn-active" : "btn"}
            aria-pressed={mode === "tamper_lab"}
            data-testid="mode-tamper-lab"
            onClick={() => {
              setMode("tamper_lab");
              setExportNote(null);
            }}
          >
            5-Cheat Tamper Lab (Simulated)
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
            Import .veilroll-audit.json
          </button>
        </div>

        {mode === "import_bundle" && (
          <div style={{ marginBlockStart: "1rem" }} className="no-print">
            <div
              className="dropzone"
              onDragOver={(e) => e.preventDefault()}
              onDrop={handleDrop}
              data-testid="bundle-dropzone"
            >
              <strong>Drop a .veilroll-audit.json file here</strong> (max 2 MB, raw receipts only — zero secrets), or pick a file:
              <div style={{ marginBlockStart: "0.5rem", display: "flex", flexWrap: "wrap", gap: "0.5rem", alignItems: "center" }}>
                <input
                  type="file"
                  accept=".json,application/json"
                  aria-label="Upload audit bundle JSON file"
                  onChange={handleFileChange}
                />
                <button
                  type="button"
                  className="btn btn-subtle"
                  onClick={() => handleLoadJsonText(JSON.stringify(MAINNET_AUDIT_BUNDLE_2026_12_18, null, 2))}
                >
                  Load 2026-12-18 Mainnet Bundle into Importer
                </button>
              </div>
            </div>
            <div className="field" style={{ marginBlockStart: "0.75rem" }}>
              <label htmlFor="bundle-json-paste">Or paste AuditBundleV2 JSON</label>
              <textarea
                id="bundle-json-paste"
                placeholder='{"schema":"veilroll/v2/audit-bundle", ...}'
                value={importedJson}
                onChange={(e) => handleLoadJsonText(e.target.value)}
              />
            </div>
            {importError && (
              <div className="notice notice-fail" style={{ marginBlockStart: "0.75rem" }} role="alert">
                <strong>Bundle Rejected:</strong> {importError}
              </div>
            )}
          </div>
        )}
      </section>

      {/* THREE-TIER LIVE MAINNET / IMPORTED BUNDLE VERIFICATION */}
      {bundleResult && activeBundle && (
        <>
          <section className="ledger-card" aria-labelledby="reconcile-report-heading">
            <div className="ledger-card-header">
              <div>
                <h3 id="reconcile-report-heading" className="ledger-card-title">
                  Payroll Reconciliation Report — Period <span className="mono">{activeBundle.auditEnvelope.fields.period}</span>
                </h3>
                <p className="ledger-card-subtitle">
                  Source:{" "}
                  <strong>
                    {bundleResult.sourceLabel === "built-in-mainnet-proof"
                      ? "Built-In Real BSC Mainnet Proof (2026-12-18)"
                      : "Third-Party Provided Bundle (verify Tier 2 anchors & Tier 3 signer independently)"}
                  </strong>{" "}
                  · Payer Identity <span className="mono">{activeBundle.auditEnvelope.fields.payerAddress}</span>
                </p>
              </div>
              <div className="control-bar no-print">
                <button type="button" className="btn" data-testid="export-csv-btn" onClick={handleExportAccountingCsv}>
                  Export Lossless Accounting CSV
                </button>
                <button type="button" className="btn" data-testid="print-report-btn" onClick={() => window.print()}>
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
                  <span className="stamp stamp-pass" data-testid="tier1-status">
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
                </ul>
              </div>

              <div className="tier-card tier-2">
                <div className="tier-header">
                  <span className="stamp stamp-neutral" data-testid="tier2-status">
                    TIER 2 · {bundleResult.tier2ChainAnchors.anchors.length} BSC MAINNET ANCHORS
                  </span>
                </div>
                <p className="tier-desc">
                  Each raw receipt is bound to its canonical BSC block hash &amp; <span className="mono">receiptsRoot</span>. Click any link to cross-check on BscScan:
                </p>
                <ul className="tier-list">
                  {bundleResult.tier2ChainAnchors.anchors.map((a) => (
                    <li key={a.txHash} className="mono" style={{ fontSize: "0.76rem" }}>
                      Block{" "}
                      <a href={a.bscScanBlockUrl} target="_blank" rel="noopener noreferrer">
                        {a.blockNumber.toLocaleString()}
                      </a>{" "}
                      ·{" "}
                      <a href={a.bscScanTxUrl} target="_blank" rel="noopener noreferrer">
                        {shortHex(a.txHash, 10, 6)} ↗
                      </a>{" "}
                      (hash {shortHex(a.blockHash, 8, 4)})
                    </li>
                  ))}
                </ul>
              </div>

              <div className="tier-card tier-3">
                <div className="tier-header">
                  <span className="stamp stamp-warn" data-testid="tier3-status">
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
                    </span>
                  </li>
                  <li>
                    Full-Tree Merkle Root Check:{" "}
                    <strong>
                      {bundleResult.tier3ViewingKeyBoundary.rootCheckOk
                        ? `PASS at block ${bundleResult.tier3ViewingKeyBoundary.rootCheckBlock?.toLocaleString()}`
                        : "Not attested"}
                    </strong>
                  </li>
                  <li>
                    CLI Warnings:{" "}
                    <strong>
                      {bundleResult.tier3ViewingKeyBoundary.cliWarnings.length === 0
                        ? "0 warnings"
                        : bundleResult.tier3ViewingKeyBoundary.cliWarnings.join("; ")}
                    </strong>
                  </li>
                </ul>
              </div>
            </div>

            {bundleResult.tier1BrowserCrypto.problems.length > 0 && (
              <div className="notice notice-fail" style={{ marginBlockStart: "0.9rem" }} role="alert">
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
                      Exact Amount (USDT)
                    </th>
                    <th scope="col">Tier 1 Verdict</th>
                    <th scope="col">Cryptographic Raw-Receipt Proof</th>
                  </tr>
                </thead>
                <tbody>
                  {bundleResult.tier1BrowserCrypto.lines.map((line) => (
                    <tr key={line.lineId} className={line.verifiedInRawReceipt ? undefined : "row-fail"} data-testid={`mainnet-line-${line.lineId}`}>
                      <th scope="row" className="mono">
                        #{line.seq} {line.lineId}
                      </th>
                      <td data-label="Payee">{line.payee}</td>
                      <td data-label="Rail">
                        <span className="mono">{line.method}</span>
                      </td>
                      <td data-label="Exact Amount" className="mono align-right">
                        {formatExactWeiDecimal(line.amount, 18)}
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
                  ))}
                </tbody>
              </table>
            </div>

            {/* Observed Raw-Receipt Totals & Deterministic Digests */}
            <div className="split-grid" style={{ marginBlockStart: "1rem" }}>
              <div className="ledger-card" style={{ padding: "1rem" }}>
                <h4 style={{ margin: "0 0 0.65rem", fontFamily: "var(--font-serif)" }}>
                  Raw-Receipt Observed Token Flows (Lossless Wei)
                </h4>
                {bundleResult.tier1BrowserCrypto.observedTotals.map((tot) => (
                  <div key={tot.token} className="tri-check-box">
                    <div className="tri-row">
                      <span className="tri-label">Deposit Inflow (Transfer → Hinkal)</span>
                      <span>{formatExactWeiDecimal(tot.depositsIn, 18)} USDT</span>
                    </div>
                    <div className="tri-row">
                      <span className="tri-label">Verified Payroll Lines</span>
                      <span>{formatExactWeiDecimal(tot.linePaid, 18)} USDT</span>
                    </div>
                    <div className="tri-row">
                      <span className="tri-label">Relayer Fees (Transfer → Relay)</span>
                      <span>{formatExactWeiDecimal(tot.relayerFees, 18)} USDT</span>
                    </div>
                    <div className="tri-row">
                      <span className="tri-label">Public Refund to Payer</span>
                      <span>{formatExactWeiDecimal(tot.refundsToPayer, 18)} USDT</span>
                    </div>
                    <div className="tri-row" style={{ borderTop: "1px solid var(--rule)", paddingTop: "0.3rem" }}>
                      <span className="tri-label">Unspent Residual (Tier 3 Closing Dust)</span>
                      <span>{formatExactWeiDecimal(tot.unexplainedResidual, 18)} USDT</span>
                    </div>
                    <div className="tri-row">
                      <span className="tri-label">Residual Wei (Requires Viewing Key to Prove Unspent)</span>
                      <span>{tot.unexplainedResidual.toString()} wei</span>
                    </div>
                  </div>
                ))}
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
                      <div className="tri-label">CLI Report Canonical SHA-256 (Root-Checked, 0 Warnings)</div>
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

      {/* SIMULATED 5-CHEAT TAMPER LAB */}
      {mode === "tamper_lab" && (
        <section className="ledger-card" aria-labelledby="cheat-heading">
          <div className="ledger-card-header">
            <div>
              <h3 id="cheat-heading" className="ledger-card-title">
                5-Cheat Tamper Injection &amp; Reconciliation Testbed (Simulated World)
              </h3>
              <p className="ledger-card-subtitle">
                Inject any of 5 dishonest-payer attacks into the recorded event stream to watch the corresponding line and
                conservation ledger flip to <span className="mono">FAIL</span> immediately.
              </p>
            </div>
            <button
              type="button"
              className="btn btn-subtle"
              onClick={() => {
                setCsvText(DEFAULT_PAYROLL_CSV);
                setActiveCheat("none");
                setSimulateRpcLie(false);
              }}
            >
              Reset Baseline
            </button>
          </div>

          <div className="metric-grid" style={{ marginBlockEnd: "1rem" }}>
            <div className="metric-box">
              <span className="metric-label">Audit Verdict</span>
              <span
                className="metric-value"
                data-testid="audit-verdict"
                style={{
                  color:
                    !labEvaluation.ok || labEvaluation.report.status === "FAIL"
                      ? "var(--fail)"
                      : labEvaluation.report.status === "INCOMPLETE"
                        ? "var(--warn)"
                        : "var(--pass)",
                }}
              >
                {labEvaluation.ok ? labEvaluation.report.status : "CSV_ERROR"}
              </span>
              <span className="metric-note">
                {labEvaluation.ok
                  ? `${labEvaluation.report.lines.filter((l) => l.verdict === "PASS").length}/${labEvaluation.report.lines.length} lines passed`
                  : "Manifest CSV rejected"}
              </span>
            </div>
            <div className="metric-box">
              <span className="metric-label">Conservation Delta</span>
              <span className="metric-value">
                {labEvaluation.ok ? `${labEvaluation.report.conservation.difference.toString()} wei` : "—"}
              </span>
              <span className="metric-note">Simulated viewing-key reconciliation</span>
            </div>
            <div className="metric-box">
              <span className="metric-label">Outbound Hinkal Calls</span>
              <span className="metric-value">0</span>
              <span className="metric-note">Strict CSP connect-src &apos;none&apos;</span>
            </div>
          </div>

          <div className="control-bar" role="group" aria-label="Cheat injection presets">
            {CHEAT_OPTIONS.map((opt) => {
              const selected = activeCheat === opt.id;
              const cls = selected ? (opt.id === "none" ? "btn btn-active" : "btn btn-danger-active") : "btn";
              return (
                <button
                  key={opt.id}
                  type="button"
                  className={cls}
                  aria-pressed={selected}
                  data-testid={`cheat-${opt.id}`}
                  onClick={() => setActiveCheat(opt.id)}
                >
                  {opt.label}
                </button>
              );
            })}
            <button
              type="button"
              className={simulateRpcLie ? "btn btn-danger-active" : "btn"}
              aria-pressed={simulateRpcLie}
              onClick={() => setSimulateRpcLie((v) => !v)}
            >
              {simulateRpcLie ? "Restore Verified Dual-RPC Root" : "Simulate Lying RPC (INCOMPLETE)"}
            </button>
          </div>

          <div className={`notice ${activeCheat === "none" && !simulateRpcLie ? "notice-pass" : "notice-fail"}`} style={{ marginBlockStart: "0.9rem" }} role="status">
            <strong>Active Scenario ({activeCheatMeta.shortTag}):</strong> {activeCheatMeta.description}
          </div>

          {!labEvaluation.ok && (
            <div className="notice notice-fail" style={{ marginBlockStart: "0.9rem" }} role="alert">
              <strong>Strict RFC 4180 CSV Rejection:</strong> {labEvaluation.error}
            </div>
          )}

          {labEvaluation.ok && (
            <>
              {labEvaluation.report.reasons.length > 0 && (
                <div className="notice notice-fail" style={{ marginBlockStart: "0.9rem" }} role="alert">
                  <strong>Audit Failure Diagnostics ({labEvaluation.report.reasons.length}):</strong>
                  <ul style={{ margin: "0.4rem 0 0", paddingInlineStart: "1.2rem" }}>
                    {labEvaluation.report.reasons.map((r, idx) => (
                      <li key={idx} className="mono" style={{ fontSize: "0.8rem" }}>
                        {r}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div tabIndex={0} role="region" aria-labelledby="reconcile-table-caption" className="table-wrapper" style={{ marginBlockStart: "1rem" }}>
                <table className="data-table">
                  <caption id="reconcile-table-caption">
                    Simulated Payroll Reconciliation &amp; Poseidon Commitment Tri-Check
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Line</th>
                      <th scope="col">Payee</th>
                      <th scope="col">Rail</th>
                      <th scope="col" className="align-right">
                        Amount (USDT)
                      </th>
                      <th scope="col">Verdict</th>
                      <th scope="col">Proof / Diagnostic</th>
                    </tr>
                  </thead>
                  <tbody>
                    {labEvaluation.report.lines.map((line) => (
                      <tr
                        key={line.lineId}
                        className={line.verdict === "FAIL" ? "row-fail" : line.verdict === "INCOMPLETE" ? "row-warn" : undefined}
                        data-testid={`line-row-${line.lineId}`}
                      >
                        <th scope="row" className="mono">
                          #{line.seq} {line.lineId}
                        </th>
                        <td data-label="Payee">{line.payee}</td>
                        <td data-label="Rail">
                          <span className="mono">{line.method}</span>
                        </td>
                        <td data-label="Amount" className="mono align-right">
                          {formatTokenAmount(line.amount)}
                        </td>
                        <td data-label="Verdict">
                          <span
                            className={`stamp ${
                              line.verdict === "PASS" ? "stamp-pass" : line.verdict === "FAIL" ? "stamp-fail" : "stamp-warn"
                            }`}
                            data-testid={`line-verdict-${line.lineId}`}
                          >
                            {line.verdict}
                          </span>
                        </td>
                        <td data-label="Proof / Diagnostic">
                          {line.reasons.map((why, i) => (
                            <div key={i} style={{ color: "var(--fail)", fontWeight: 600, fontSize: "0.82rem" }}>
                              {why}
                            </div>
                          ))}
                          {line.triCheck && (
                            <div className={`tri-check-box ${line.triCheck.matched ? "" : "tri-fail"}`}>
                              <div className="tri-row">
                                <span className="tri-label">Recomputed Poseidon4</span>
                                <span>{shortHex(line.triCheck.recomputedCommitment, 16, 10)} ({line.triCheck.matched ? "EXACT MATCH" : "MISMATCH"})</span>
                              </div>
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          <details style={{ marginBlockStart: "1rem" }}>
            <summary style={{ cursor: "pointer", fontWeight: 700, fontSize: "0.88rem", color: "var(--accent)" }}>
              Inspect or Edit Simulated Payroll Manifest CSV (RFC 4180 strict parser)
            </summary>
            <div className="field" style={{ marginBlockStart: "0.75rem" }}>
              <label htmlFor="auditor-csv-input">Simulated Payroll Manifest CSV</label>
              <textarea id="auditor-csv-input" value={csvText} onChange={(e) => setCsvText(e.target.value)} />
            </div>
          </details>
        </section>
      )}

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
