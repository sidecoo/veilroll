import { useCallback, useEffect, useMemo, useState, type ChangeEvent } from "react";
import {
  exportSplitManifestCsv,
  formatExactWeiDecimal,
  formatTokenAmount,
  type DelayWindowPreset,
} from "@veilroll/core/src/index.js";
import { ContractorInvoiceWidget } from "./ContractorInvoiceWidget";
import {
  BATCH_PRIVATE_ROUTING_CSV,
  DEFAULT_PAYROLL_CSV,
  DEFAULT_PR_BATCH_1_TO_3_CSV,
  NON_ROUND_PAYROLL_CSV,
} from "../lib/auditor";
import {
  appendInvoiceToManifestCsv,
  parseContractorInvoiceLink,
  type VerifiedContractorInvoice,
} from "../lib/invoiceLink";
import {
  hasInjectedEthereum,
  signAuditManifestZeroNetwork,
  type SignedManifestResult,
  type SignerMode,
} from "../lib/eip191Signer";
import type { LiveBscQuote, LiveExecutionOutcome, LiveExecutionProgress } from "../lib/hinkalBrowserClient";
import {
  clearSavedPendingSchedule,
  loadSavedPendingSchedule,
  validateLiveLinesForMode,
  type SavedPendingSchedule,
} from "../lib/livePayGuards";
import {
  DEFAULT_PLANNER_SETTINGS,
  MAINNET_DEMO_PLANNER_SETTINGS,
  evaluatePayrollPlan,
  type CrashScenario,
  type PlannerSettings,
} from "../lib/planner";
import { MAINNET_AUDIT_BUNDLE_2026_12_18 } from "../data/mainnetProofBundle";
import {
  LIVE_BATCH_PRIVATE_ROUTING_PROOF,
  LIVE_BROWSER_SHIELDED_PROOF,
  LIVE_MAINNET_PROOF,
  LIVE_PRIVATE_ROUTING_PROOF,
} from "../data/verifiedEvidence";

const DELAY_WINDOWS: DelayWindowPreset[] = ["15m", "30m", "1h", "24h"];
const LIVE_PR_DELAY_OPTIONS: { label: string; seconds: number }[] = [
  { label: "Fast (0s)", seconds: 0 },
  { label: "5 min", seconds: 300 },
  { label: "15 min", seconds: 900 },
  { label: "30 min", seconds: 1800 },
  { label: "1 hour", seconds: 3600 },
  { label: "24 hours", seconds: 86400 },
];

const CRASH_SCENARIOS: { id: CrashScenario; label: string }[] = [
  { id: "clean", label: "Normal Completion" },
  { id: "crash_before_send", label: "Crash 1: Before Send" },
  { id: "crash_after_send_landed", label: "Crash 2: After Send (Landed)" },
  { id: "crash_after_send_uncertain", label: "Crash 3: Timeout (Unknown)" },
];

export function PayrollPlanner({ invoiceFocusTrigger }: { invoiceFocusTrigger?: number } = {}) {
  const [csvText, setCsvText] = useState(DEFAULT_PR_BATCH_1_TO_3_CSV);
  const [settings, setSettings] = useState<PlannerSettings>(DEFAULT_PLANNER_SETTINGS);
  const [crash, setCrash] = useState<CrashScenario>("clean");
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const [liveErrorAnnouncement, setLiveErrorAnnouncement] = useState("");
  const [demoSelfAuditActive, setDemoSelfAuditActive] = useState(false);
  const [signedManifest, setSignedManifest] = useState<SignedManifestResult | null>(null);
  const [signingBusy, setSigningBusy] = useState(false);
  const [signingError, setSigningError] = useState<string | null>(null);
  const [splitCompiledNote, setSplitCompiledNote] = useState<string | null>(null);
  const [invoiceImportBanner, setInvoiceImportBanner] = useState<{ ok: boolean; message: string } | null>(null);

  // Live BSC Mainnet Hinkal SDK execution state (strictly lazy-loaded on click)
  const [liveMode, setLiveMode] = useState<"private_routing" | "deposit" | "transfer">("private_routing");
  const [liveDelaySec, setLiveDelaySec] = useState<number>(300);
  const [liveQuoteBusy, setLiveQuoteBusy] = useState(false);
  const [liveQuote, setLiveQuote] = useState<LiveBscQuote | null>(null);
  const [liveQuoteError, setLiveQuoteError] = useState<string | null>(null);
  const [liveExecBusy, setLiveExecBusy] = useState(false);
  const [liveProgress, setLiveProgress] = useState<LiveExecutionProgress | null>(null);
  const [liveOutcome, setLiveOutcome] = useState<LiveExecutionOutcome | null>(null);
  const [liveExecError, setLiveExecError] = useState<string | null>(null);
  const [savedSchedule, setSavedSchedule] = useState<SavedPendingSchedule | null>(() => loadSavedPendingSchedule());

  const plan = useMemo(() => evaluatePayrollPlan(csvText, settings, crash), [csvText, settings, crash]);
  const liveModeCompat = useMemo(() => validateLiveLinesForMode(liveMode, plan.lines), [liveMode, plan.lines]);

  const handleImportInvoice = useCallback(
    (invoice: VerifiedContractorInvoice, source: "url_fragment" | "direct_append" | "pasted_link") => {
      setDemoSelfAuditActive(false);
      setSplitCompiledNote(null);
      setCsvText((prev) => {
        const res = appendInvoiceToManifestCsv(prev, invoice);
        if (res.conflict) {
          setInvoiceImportBanner({
            ok: false,
            message: res.conflict.reason,
          });
          return res.csv;
        }
        setInvoiceImportBanner({
          ok: true,
          message: res.alreadyPresent
            ? `Invoice ${invoice.checksum} (${invoice.payee}, ${invoice.amount} USDT) is already present as line ${res.lineId} in the /pay payroll manifest.`
            : `Auto-imported contractor invoice ${res.lineId}: ${invoice.payee} · ${invoice.amount} USDT (${invoice.method}, checksum ${invoice.checksum}) via ${source === "url_fragment" ? "#invoice= URL fragment" : source === "pasted_link" ? "verified invoice link" : "local invoice builder"}.`,
        });
        return res.csv;
      });
    },
    [],
  );

  // Auto-import #invoice=... (or ?invoice=...) when Finance opens a contractor payment request link
  useEffect(() => {
    if (typeof window === "undefined") return;
    const processLocationInvoice = () => {
      const candidate = window.location.hash.includes("invoice=")
        ? window.location.hash
        : window.location.search.includes("invoice=")
          ? window.location.search
          : "";
      if (!candidate) return;
      const parsed = parseContractorInvoiceLink(candidate);
      if (!parsed.ok) {
        setInvoiceImportBanner({ ok: false, message: `Rejected invoice URL: ${parsed.error}` });
        return;
      }
      handleImportInvoice(parsed.invoice, "url_fragment");
    };
    processLocationInvoice();
    window.addEventListener("hashchange", processLocationInvoice);
    return () => window.removeEventListener("hashchange", processLocationInvoice);
  }, [handleImportInvoice]);

  const handleCsvUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 512 * 1024) {
      setLiveExecError("CSV file exceeds 512 KB safety limit.");
      return;
    }
    setCsvText(await file.text());
    setSplitCompiledNote(null);
  };

  const handleFetchLiveQuote = async () => {
    setLiveQuoteBusy(true);
    setLiveQuoteError(null);
    try {
      const { fetchLiveBscHinkalQuote } = await import("../lib/hinkalBrowserClient");
      const q = await fetchLiveBscHinkalQuote(plan.lines);
      setLiveQuote(q);
    } catch (e) {
      setLiveQuote(null);
      setLiveQuoteError((e as Error).message);
    } finally {
      setLiveQuoteBusy(false);
    }
  };

  const handleExecuteLivePayroll = async () => {
    setLiveExecBusy(true);
    setLiveExecError(null);
    setLiveOutcome(null);
    try {
      const { executeLiveHinkalPayout } = await import("../lib/hinkalBrowserClient");
      const res = await executeLiveHinkalPayout({
        mode: liveMode,
        lines: plan.lines,
        depositAmountWei: plan.depositAmount,
        delaySeconds: liveDelaySec,
        onProgress: setLiveProgress,
      });
      setLiveOutcome(res);
      setSavedSchedule(loadSavedPendingSchedule());
    } catch (e) {
      setLiveExecError((e as Error).message);
      setSavedSchedule(loadSavedPendingSchedule());
    } finally {
      setLiveExecBusy(false);
    }
  };

  const handleResumePendingSchedule = async () => {
    const current = savedSchedule ?? loadSavedPendingSchedule();
    if (!current) return;
    setLiveExecBusy(true);
    setLiveExecError(null);
    try {
      const { resumeLivePrivateRoutingCheck } = await import("../lib/hinkalBrowserClient");
      const res = await resumeLivePrivateRoutingCheck(current, { onProgress: setLiveProgress });
      setLiveOutcome(res);
      setSavedSchedule(loadSavedPendingSchedule());
    } catch (e) {
      setLiveExecError((e as Error).message);
    } finally {
      setLiveExecBusy(false);
    }
  };

  const handleCompileSplitManifest = () => {
    if (plan.lines.length === 0) return;
    const exported = exportSplitManifestCsv(plan.denominationSchedule, plan.lines, {
      saltSeed: `split-${settings.period}-${settings.windowPreset}`,
    });
    setCsvText(exported.csv.trimEnd());
    setSettings((prev) => ({
      ...prev,
      denominationSplitEnabled: true,
      publicRefundToPayer: false,
      depositUsdt: formatExactWeiDecimal(
        plan.totalLines + plan.denominationSchedule.metrics.feesAfterWei + 2_000_000_000_000_000_000n,
        18,
      ),
    }));
    setSplitCompiledNote(
      `Compiled ${plan.lines.length} lines into ${exported.lines.length} executable standard-denomination child legs with [parent:<lineId>] tags for closed-loop EIP-191 signing and @veilroll/audit reconciliation.`,
    );
  };

  const handleSignManifest = async (mode: SignerMode) => {
    setSigningBusy(true);
    setSigningError(null);
    try {
      const res = await signAuditManifestZeroNetwork({
        lines: plan.lines,
        period: settings.period,
        depositAmount: plan.depositAmount,
        mode,
      });
      setSignedManifest(res);
    } catch (e) {
      setSignedManifest(null);
      setSigningError((e as Error).message);
    } finally {
      setSigningBusy(false);
    }
  };

  const handleDownloadSignedEnvelope = () => {
    if (!signedManifest) return;
    const blob = new Blob([JSON.stringify(signedManifest.envelope, null, 2) + "\n"], {
      type: "application/json;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `veilroll-${signedManifest.envelope.fields.period}-audit-envelope.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const update = <K extends keyof PlannerSettings>(key: K, value: PlannerSettings[K]) => {
    setDemoSelfAuditActive(false);
    setSettings((prev) => ({ ...prev, [key]: value }));
  };

  const decimalPattern = /^\d+(\.\d{1,18})?$/;
  const isFieldInvalid = (id: string, val: string): boolean => Boolean(touched[id]) && !decimalPattern.test(val.trim());
  const handleDecimalBlur = (id: string, label: string, val: string) => {
    setTouched((prev) => ({ ...prev, [id]: true }));
    if (!decimalPattern.test(val.trim())) {
      setLiveErrorAnnouncement(`${label}: Enter a valid decimal USDT amount.`);
    } else {
      setLiveErrorAnnouncement("");
    }
  };

  const loadOwnMainnetDemoForFirewall = () => {
    setCsvText(MAINNET_AUDIT_BUNDLE_2026_12_18.manifestCsv);
    setSettings(MAINNET_DEMO_PLANNER_SETTINGS);
    setDemoSelfAuditActive(true);
    setSplitCompiledNote(null);
  };

  return (
    <div className="panel-inner">
      {/* Live BSC Mainnet Pay Console (Lazy @hinkal/common@0.4.2 + MetaMask) */}
      <section className="ledger-card live-console-card" aria-labelledby="live-pay-heading" data-testid="live-pay-console">
        <div className="ledger-card-header">
          <div>
            <h2 id="live-pay-heading" className="ledger-card-title">
              Live BSC Mainnet Pay Console — Powered by <span className="mono">@hinkal/common@0.4.2</span>
            </h2>
            <p className="ledger-card-subtitle">
              Import or edit a payroll CSV, fetch live BSC Mainnet Hinkal fees (no wallet funds required), and execute{" "}
              <strong>Private Routing batches</strong> (<span className="mono">depositAndWithdraw</span>),{" "}
              <strong>Shield Deposit</strong> (<span className="mono">deposit</span>), or{" "}
              <strong>Private Transfer</strong> (<span className="mono">transfer</span>) directly with MetaMask. SDK is
              lazy-loaded on click (0 network requests on page load).
            </p>
          </div>
          <span className="stamp stamp-pass" data-testid="live-sdk-badge">
            LIVE HINKAL SDK · LAZY LOADED
          </span>
        </div>

        <div className="control-bar" style={{ marginBlockEnd: "0.75rem" }}>
          <button
            type="button"
            className="btn btn-active"
            data-testid="load-runnable-pr-1to3-preset"
            onClick={() => {
              setDemoSelfAuditActive(false);
              setSplitCompiledNote(null);
              setCsvText(DEFAULT_PR_BATCH_1_TO_3_CSV);
              setLiveMode("private_routing");
              setSettings(DEFAULT_PLANNER_SETTINGS);
            }}
          >
            Load 1→3 Equal-Denom Batch (0.50 × 3 USDT · Runnable)
          </button>
          <button
            type="button"
            className="btn"
            data-testid="load-mixed-payroll-preset"
            onClick={() => {
              setDemoSelfAuditActive(false);
              setSplitCompiledNote(null);
              setCsvText(DEFAULT_PAYROLL_CSV);
              setSettings(DEFAULT_PLANNER_SETTINGS);
            }}
          >
            Load 4-Line Mixed Payroll (Private + Public)
          </button>
          <button
            type="button"
            className="btn btn-subtle"
            data-testid="load-batch-pr-preset"
            onClick={() => {
              setDemoSelfAuditActive(false);
              setSplitCompiledNote(null);
              setCsvText(BATCH_PRIVATE_ROUTING_CSV);
              setLiveMode("private_routing");
              setSettings((prev) => ({
                ...prev,
                period: "2026-12-30-v6-batch-pr",
                perLineMaxUsdt: "5",
                totalMaxUsdt: "10",
                depositUsdt: "5",
                refundReserveUsdt: "0.05",
              }));
            }}
          >
            Load Placeholder Sample (Guard Demo)
          </button>
          <label className="btn btn-subtle" style={{ cursor: "pointer" }}>
            Import CSV File
            <input type="file" accept=".csv,text/csv" onChange={handleCsvUpload} style={{ display: "none" }} />
          </label>
        </div>

        {invoiceImportBanner && (
          <div
            className={`notice ${invoiceImportBanner.ok ? "notice-pass" : "notice-fail"}`}
            role={invoiceImportBanner.ok ? "status" : "alert"}
            data-testid={invoiceImportBanner.ok ? "invoice-auto-import-banner" : "invoice-auto-import-error"}
            style={{ marginBlockEnd: "0.75rem" }}
          >
            <strong>{invoiceImportBanner.ok ? "Contractor Invoice Imported:" : "Invoice Integrity Failure:"}</strong>{" "}
            {invoiceImportBanner.message}
          </div>
        )}

        <div className="field" style={{ marginBlockEnd: "0.85rem" }}>
          <label htmlFor="payroll-csv-input">
            Payroll Manifest CSV ({plan.lines.length} parsed lines · Total {formatTokenAmount(plan.totalLines)} USDT)
          </label>
          <textarea
            id="payroll-csv-input"
            data-testid="payroll-csv-textarea"
            value={csvText}
            onChange={(e) => {
              setCsvText(e.target.value);
              setSplitCompiledNote(null);
            }}
          />
        </div>

        {plan.lines.length > 0 && (
          <div
            tabIndex={0}
            role="region"
            aria-labelledby="payroll-manifest-table-caption"
            className="table-wrapper"
            style={{ marginBlockEnd: "0.85rem" }}
          >
            <table className="data-table" data-testid="payroll-manifest-table">
              <caption id="payroll-manifest-table-caption">
                Active /pay Payroll Manifest Line Items ({plan.lines.length} lines · {formatTokenAmount(plan.totalLines)} USDT)
              </caption>
              <thead>
                <tr>
                  <th scope="col">Line</th>
                  <th scope="col">Contractor</th>
                  <th scope="col">Rail</th>
                  <th scope="col">Destination</th>
                  <th scope="col" className="align-right">
                    Amount (USDT)
                  </th>
                  <th scope="col">Memo</th>
                </tr>
              </thead>
              <tbody>
                {plan.lines.map((line) => {
                  const dest =
                    line.method === "private"
                      ? `${line.address.split(",")[0]?.slice(0, 12) ?? line.address.slice(0, 12)}…${line.address.split(",")[0]?.slice(-6) ?? ""} (shielded)`
                      : line.address
                        ? `${line.address.slice(0, 10)}…${line.address.slice(-6)}`
                        : "—";
                  return (
                    <tr key={`${line.seq}-${line.lineId}`} data-testid={`payroll-row-${line.lineId}`}>
                      <th scope="row" className="mono">
                        #{line.seq} {line.lineId}
                      </th>
                      <td data-label="Contractor">{line.payee}</td>
                      <td data-label="Rail" className="mono">
                        {line.method}
                      </td>
                      <td data-label="Destination" className="mono">
                        {dest}
                      </td>
                      <td data-label="Amount (USDT)" className="mono align-right">
                        {formatExactWeiDecimal(line.amount, 18)}
                      </td>
                      <td data-label="Memo">{line.memo || "—"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <div className="form-grid" style={{ marginBlockEnd: "0.85rem" }}>
          <div className="field">
            <label htmlFor="live-hinkal-mode">Hinkal Execution Path</label>
            <select
              id="live-hinkal-mode"
              data-testid="live-mode-select"
              value={liveMode}
              onChange={(e) => setLiveMode(e.target.value as "private_routing" | "deposit" | "transfer")}
            >
              <option value="private_routing">Private Routing Batch (depositAndWithdraw · 1 tx → N payees)</option>
              <option value="deposit">Shield Deposit (Public → Shielded pool)</option>
              <option value="transfer">Private Stealth Transfer (Shielded → Shielded)</option>
            </select>
          </div>
          {liveMode === "deposit" ? (
            <div className="field">
              <label htmlFor="live-deposit-amt">Shield Deposit Amount (USDT)</label>
              <span className="field-hint">
                Amount to shield from wallet into Hinkal pool (synced with Budget Limits below)
              </span>
              <input
                id="live-deposit-amt"
                data-testid="live-deposit-amount-input"
                type="text"
                inputMode="decimal"
                value={settings.depositUsdt}
                onChange={(e) => update("depositUsdt", e.target.value)}
              />
            </div>
          ) : liveMode === "transfer" ? (
            <div className="field">
              <label htmlFor="live-transfer-summary">Shielded → Shielded Mode A Execution</label>
              <span className="field-hint">
                Local Groth16 proofs in browser WebWorker; confirms &amp; syncs Merkle tree between sequential legs (0 public
                recipients exposed on BscScan)
              </span>
              <input
                id="live-transfer-summary"
                data-testid="live-transfer-summary-input"
                type="text"
                readOnly
                value={`${plan.lines.filter((l) => l.method === "private").length} private leg(s) · ${formatTokenAmount(plan.totalLines)} USDT total`}
              />
            </div>
          ) : (
            <div className="field">
              <label htmlFor="live-pr-delay">Private Routing Completion Deadline Window (txCompletionTime)</label>
              <span className="field-hint">
                Sent as Unix timestamp (now + window); completion deadline only, not a minimum wait time
              </span>
              <select
                id="live-pr-delay"
                value={liveDelaySec}
                onChange={(e) => setLiveDelaySec(Number(e.target.value))}
              >
                {LIVE_PR_DELAY_OPTIONS.map((o) => (
                  <option key={o.seconds} value={o.seconds}>
                    {o.label} (+{o.seconds}s Unix deadline)
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        <div className="control-bar" style={{ marginBlockEnd: "0.85rem" }}>
          <button
            type="button"
            className="btn btn-active"
            disabled={liveQuoteBusy}
            data-testid="fetch-live-quote-btn"
            onClick={() => void handleFetchLiveQuote()}
          >
            {liveQuoteBusy ? "Quoting Live BSC Mainnet..." : "Fetch Live BSC Mainnet Quote & Pool Root (0-Fund)"}
          </button>
          <button
            type="button"
            className="btn"
            disabled={liveExecBusy || !plan.ok || !liveModeCompat.ok}
            data-testid="execute-live-hinkal-btn"
            onClick={() => void handleExecuteLivePayroll()}
          >
            {liveExecBusy ? "Executing via MetaMask..." : "Connect MetaMask & Execute via Hinkal"}
          </button>
          {savedSchedule && !savedSchedule.completed && (
            <button
              type="button"
              className="btn btn-active"
              disabled={liveExecBusy}
              data-testid="resume-pending-schedule-btn"
              onClick={() => void handleResumePendingSchedule()}
            >
              Re-check Saved Schedule ({savedSchedule.scheduleId.slice(0, 10)}…)
            </button>
          )}
          <a className="btn btn-subtle" href="/offline.html">
            Need Air-Gapped Offline Audit? (/offline.html) ↗
          </a>
        </div>

        {!liveModeCompat.ok && liveModeCompat.error && (
          <div className="notice notice-warn" role="status" data-testid="live-mode-compat-warning" style={{ marginBlockEnd: "0.75rem" }}>
            <strong>Execution Guard ({liveMode}):</strong> {liveModeCompat.error}
          </div>
        )}

        {liveQuoteError && (
          <div className="notice notice-fail" role="alert" data-testid="live-quote-error" style={{ marginBlockEnd: "0.75rem" }}>
            <strong>Live Quote Notice:</strong> {liveQuoteError}
          </div>
        )}

        {liveQuote && (
          <div className="tri-check-box" data-testid="live-quote-output" style={{ marginBlockEnd: "0.75rem" }}>
            <div className="tri-row">
              <span className="tri-label">Live BSC Mainnet Block &amp; RPC</span>
              <span>
                Block #{liveQuote.blockNumber.toLocaleString()} ({liveQuote.rpcUrl})
              </span>
            </div>
            <div className="tri-row">
              <span className="tri-label">Live Hinkal Pool Root / Leaves (m_index)</span>
              <span>
                {liveQuote.hinkalOnChainRoot.slice(0, 18)}… ({liveQuote.hinkalLeafCount.toLocaleString()} leaves)
              </span>
            </div>
            <div className="tri-row">
              <span className="tri-label">Live Hinkal Fee Quote (USDT)</span>
              <span>
                flatFee {liveQuote.flatFeeUsdt.slice(0, 10)} USDT + {liveQuote.variableRateBps} bps · Gas{" "}
                {liveQuote.gasPriceGwei} gwei (~{liveQuote.estimatedGasBnb} BNB)
              </span>
            </div>
            <div className="tri-row">
              <span className="tri-label">Batch Total ({liveQuote.recipientCount} legs)</span>
              <span>
                Net {liveQuote.totalNetUsdt} USDT → Gross {liveQuote.totalGrossUsdt} USDT (Fee {liveQuote.totalHinkalFeeUsdt}{" "}
                USDT)
              </span>
            </div>
          </div>
        )}

        {liveProgress && (
          <div
            className="notice notice-warn"
            role="status"
            data-testid="live-progress-banner"
            style={{ marginBlockEnd: "0.75rem" }}
          >
            <strong>[{liveProgress.stage.toUpperCase()}]</strong> {liveProgress.message}
          </div>
        )}

        {liveExecError && (
          <div className="notice notice-fail" role="alert" data-testid="live-exec-error" style={{ marginBlockEnd: "0.75rem" }}>
            <strong>Execution Notice:</strong> {liveExecError}
          </div>
        )}

        {liveOutcome && (
          <div
            className={`notice ${liveOutcome.verifiedComplete ? "notice-pass" : "notice-warn"}`}
            data-testid="live-exec-outcome"
            style={{ marginBlockEnd: "0.75rem" }}
          >
            <strong>
              {liveOutcome.verifiedComplete
                ? `Live Hinkal Execution Verified (${liveOutcome.mode})`
                : `Live Hinkal Execution Pending / Unverified (${liveOutcome.mode})`}
              :
            </strong>{" "}
            Payer <span className="mono">{liveOutcome.payerAddress}</span>
            <div style={{ marginTop: "0.25rem" }}>{liveOutcome.statusDetail}</div>
            {liveOutcome.depositTxHash && (
              <div>
                Deposit:{" "}
                <a href={`https://bscscan.com/tx/${liveOutcome.depositTxHash}`} target="_blank" rel="noopener noreferrer" className="mono">
                  {liveOutcome.depositTxHash} ↗
                </a>
              </div>
            )}
            {liveOutcome.scheduleId && (
              <div>
                Schedule <span className="mono">{liveOutcome.scheduleId}</span> — Status:{" "}
                <strong>{liveOutcome.scheduleStatus}</strong>
              </div>
            )}
            {liveOutcome.txHashes.map((h) => (
              <div key={h}>
                Tx:{" "}
                <a href={`https://bscscan.com/tx/${h}`} target="_blank" rel="noopener noreferrer" className="mono">
                  {h} ↗
                </a>
              </div>
            ))}
            {!liveOutcome.verifiedComplete && savedSchedule && !savedSchedule.completed && (
              <div className="control-bar" style={{ marginTop: "0.5rem" }}>
                <button
                  type="button"
                  className="btn btn-active"
                  disabled={liveExecBusy}
                  onClick={() => void handleResumePendingSchedule()}
                >
                  Re-check Schedule Status (No Re-Deposit)
                </button>
                <button
                  type="button"
                  className="btn btn-subtle"
                  onClick={() => {
                    clearSavedPendingSchedule();
                    setSavedSchedule(null);
                  }}
                >
                  Dismiss Saved Schedule
                </button>
              </div>
            )}
          </div>
        )}

        <div className="notice notice-pass" data-testid="mainnet-proof-completed-banner">
          <strong>Completed BSC Mainnet Proofs (17 Real Txs · 4 Payment Paths):</strong>{" "}
          <span className="stamp stamp-pass" style={{ marginInline: "0.35rem" }}>
            {LIVE_MAINNET_PROOF.status}
          </span>{" "}
          <strong>(1) Scope D · 2027-01-01 /pay Browser Mode A 1→3 Shielded→Shielded</strong> (
          {LIVE_BROWSER_SHIELDED_PROOF.equalDenominationLabel}, fresh <span className="mono">nonce=0</span> payer{" "}
          <span className="mono">0xb8af…3Eb9</span>,{" "}
          <a
            href={`https://bscscan.com/tx/${LIVE_BROWSER_SHIELDED_PROOF.depositTxHash}`}
            target="_blank"
            rel="noopener noreferrer"
            className="mono"
          >
            0xc047…c4d0 ↗
          </a>{" "}
          → 125s (+276 blks) intentional delay between pool entry and first payout → 3 stealth transfers with 0 public recipients exposed + 3 staggered contractor withdrawals,
          3/3 Poseidon4 matched, 0 wei delta) +{" "}
          <strong>(2) Scope C · 2026-12-31 1→3 Batch Private Routing</strong> ({LIVE_BATCH_PRIVATE_ROUTING_PROOF.equalDenominationLabel},
          fresh <span className="mono">nonce=0</span> payer <span className="mono">0x5Fa0…4FBe</span>,{" "}
          <a
            href={`https://bscscan.com/tx/${LIVE_BATCH_PRIVATE_ROUTING_PROOF.depositTxHash}`}
            target="_blank"
            rel="noopener noreferrer"
            className="mono"
          >
            0x53b8…a28f ↗
          </a>{" "}
          → 3 relayed payouts, 3/3 Poseidon4 matched, 0 wei delta) +{" "}
          <strong>(3) Scope A · 2026-12-18 4-Tx Shielded Payroll</strong> (local Groth16,{" "}
          {LIVE_MAINNET_PROOF.rootCheckLeaves.toLocaleString()}-leaf root matched at block{" "}
          {LIVE_MAINNET_PROOF.rootCheckBlock.toLocaleString()}, 0 wei delta) +{" "}
          <strong>(4) Scope B · 2026-12-24 2-Tx PR-01</strong> ({LIVE_PRIVATE_ROUTING_PROOF.totalNetFeeUsd} net fee, 0 wei delta).
        </div>
      </section>

      {/* Contractor Request Shielded Payment: Integrity-Checksummed #invoice= Link & Local SVG QR */}
      <ContractorInvoiceWidget onImportInvoice={handleImportInvoice} autoFocusTrigger={invoiceFocusTrigger} />

      {/* Zero-Network In-Browser EIP-191 Payroll Manifest Signer */}
      <section className="ledger-card" aria-labelledby="eip191-signer-heading" data-testid="eip191-manifest-signer">
        <div className="ledger-card-header">
          <div>
            <h3 id="eip191-signer-heading" className="ledger-card-title">
              Pre-Payment EIP-191 Payroll Manifest Signer (<span className="mono">veilroll/v1/audit</span>)
            </h3>
            <p className="ledger-card-subtitle">
              Commit the payroll Merkle root before funding using local <span className="mono">window.ethereum</span> (
              <span className="mono">personal_sign</span>) or an in-memory ephemeral demo key — works completely locally with 0
              RPC calls.
            </p>
          </div>
          <span
            className={`stamp ${signedManifest?.verification.ok ? "stamp-pass" : "stamp-neutral"}`}
            data-testid="eip191-sign-status"
          >
            {signedManifest?.verification.ok
              ? signedManifest.mode === "eip1193"
                ? "EIP-191 SIGNED (WALLET · 0 NETWORK)"
                : "EIP-191 SIGNED (EPHEMERAL KEY · 0 NETWORK)"
              : "READY TO SIGN"}
          </span>
        </div>

        <div className="control-bar" style={{ marginBlockEnd: "0.75rem" }}>
          <button
            type="button"
            className="btn btn-active"
            disabled={signingBusy || !plan.ok}
            data-testid="sign-manifest-wallet-btn"
            onClick={() => void handleSignManifest("eip1193")}
          >
            Sign Manifest with Wallet (personal_sign)
          </button>
          <button
            type="button"
            className="btn"
            disabled={signingBusy || !plan.ok}
            data-testid="sign-manifest-ephemeral-btn"
            onClick={() => void handleSignManifest("ephemeral_demo")}
          >
            Sign with Ephemeral Demo Key (No Wallet Needed)
          </button>
          {signedManifest && (
            <button type="button" className="btn btn-subtle" onClick={handleDownloadSignedEnvelope}>
              Download audit-envelope.json
            </button>
          )}
        </div>

        <div className="metric-note" style={{ marginBlockEnd: "0.5rem" }}>
          EIP-1193 Provider Status:{" "}
          <span className="mono">
            {hasInjectedEthereum()
              ? "window.ethereum detected (local IPC personal_sign ready)"
              : "no wallet extension detected (use Ephemeral Demo Key to verify full EIP-191 flow)"}
          </span>
        </div>

        {signingError && (
          <div className="notice notice-fail" role="alert" data-testid="eip191-sign-error">
            <strong>Signing Notice:</strong> {signingError}
          </div>
        )}

        {signedManifest && (
          <div className="tri-check-box" data-testid="eip191-signed-output">
            <div className="tri-row">
              <span className="tri-label">Verified EIP-191 Payer Signer</span>
              <span className="mono" data-testid="eip191-recovered-signer">
                {signedManifest.verification.signer} ({signedManifest.verification.ok ? "VERIFY PASS" : "VERIFY FAIL"})
              </span>
            </div>
            <div className="tri-row">
              <span className="tri-label">Signed Manifest Merkle Root</span>
              <span className="mono">{signedManifest.envelope.fields.root}</span>
            </div>
            <div className="tri-row">
              <span className="tri-label">Lines / Period / Deposit Plan</span>
              <span className="mono">
                {signedManifest.envelope.fields.lineCount} lines · {signedManifest.envelope.fields.period} ·{" "}
                {formatExactWeiDecimal(plan.depositAmount, 18)} USDT
              </span>
            </div>
            <div className="tri-row">
              <span className="tri-label">EIP-191 Signature (65 bytes)</span>
              <span className="mono">
                {signedManifest.envelope.signature.slice(0, 34)}…{signedManifest.envelope.signature.slice(-16)}
              </span>
            </div>
          </div>
        )}
      </section>

      {/* Anti-25 bps flatFee Fixed-Denomination Auto-Splitter & Randomized Delay Compiler (Closed-Loop parentLineId!) */}
      <section className="ledger-card" aria-labelledby="splitter-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="splitter-heading" className="ledger-card-title">
              Fixed-Denomination Auto-Splitter &amp; Randomized Schedule Compiler (<span className="mono">parentLineId</span>)
            </h3>
            <p className="ledger-card-subtitle">
              Decomposes arbitrary <strong>Shielded Pool (<span className="mono">private</span>)</strong> salaries into standard
              denomination buckets (<span className="mono">{plan.denominationSchedule.bucketsUsedLabels.join(" / ")} USDT</span>)
              across <span className="mono">15m / 30m / 1h / 24h</span> randomized schedules and compiles executable child legs
              tagged with <span className="mono">[parent:&lt;lineId&gt;]</span> for closed-loop EIP-191 signing and{" "}
              <span className="mono">@veilroll/audit</span> reconciliation. (Does not split{" "}
              <span className="mono">public</span> or <span className="mono">private_routing</span> legs — enter standard
              denominations directly for Private Routing.)
            </p>
          </div>
          <span
            className={`stamp ${settings.denominationSplitEnabled && plan.denominationSchedule.metrics.multiPayeeMixingAchieved ? "stamp-pass" : "stamp-warn"}`}
            data-testid="splitter-inversion-badge"
          >
            1-TX SALARY INVERSION: {plan.denominationSchedule.metrics.singleTxExactSalaryExposedBeforePct}% →{" "}
            {settings.denominationSplitEnabled
              ? `${plan.denominationSchedule.metrics.singleTxExactSalaryExposedAfterPct}% (SPLIT READY)`
              : `${plan.denominationSchedule.metrics.singleTxExactSalaryExposedBeforePct}% (SPLIT OFF)`}
          </span>
        </div>

        <div className="control-bar" style={{ marginBlockEnd: "0.9rem" }} role="group" aria-label="Delay window selector">
          <label style={{ display: "inline-flex", alignItems: "center", gap: "0.4rem", fontSize: "0.85rem", fontWeight: 600 }}>
            <input
              type="checkbox"
              style={{ width: "auto" }}
              data-testid="toggle-denomination-split"
              checked={settings.denominationSplitEnabled}
              onChange={(e) => update("denominationSplitEnabled", e.target.checked)}
            />
            Enable Fixed-Denomination Auto-Split
          </label>
          <span className="metric-label" style={{ marginInlineStart: "0.5rem" }}>
            Schedule Window:
          </span>
          {DELAY_WINDOWS.map((w) => (
            <button
              key={w}
              type="button"
              className={settings.windowPreset === w ? "btn btn-active" : "btn btn-subtle"}
              data-testid={`poisson-window-${w}`}
              onClick={() => update("windowPreset", w)}
            >
              {w}
            </button>
          ))}
          <button
            type="button"
            className="btn btn-active"
            data-testid="compile-split-manifest-btn"
            disabled={plan.lines.length === 0}
            onClick={handleCompileSplitManifest}
          >
            Compile Executable Split CSV (parentLineId)
          </button>
        </div>

        {splitCompiledNote && (
          <div className="notice notice-pass" style={{ marginBlockEnd: "0.85rem" }} data-testid="split-compiled-notice">
            <strong>Closed-Loop Split Manifest Ready:</strong> {splitCompiledNote}
          </div>
        )}

        <div className="metric-grid" style={{ marginBlockEnd: "1rem" }}>
          <div className="metric-box">
            <span className="metric-label">1-Tx Salary Inversion Risk</span>
            <span
              className="metric-value"
              style={{
                color:
                  settings.denominationSplitEnabled && plan.denominationSchedule.metrics.singleTxExactSalaryExposedAfterPct === 0
                    ? "var(--pass)"
                    : "var(--fail)",
              }}
            >
              {plan.denominationSchedule.metrics.singleTxExactSalaryExposedBeforePct}% →{" "}
              {settings.denominationSplitEnabled
                ? `${plan.denominationSchedule.metrics.singleTxExactSalaryExposedAfterPct}%`
                : `${plan.denominationSchedule.metrics.singleTxExactSalaryExposedBeforePct}%`}
            </span>
            <span className="metric-note">
              Single-tx only (multi-payee mixing:{" "}
              {plan.denominationSchedule.metrics.multiPayeeMixingAchieved ? "ACTIVE ≥2 payees" : "NEEDS ≥2 payees + ≥1h"})
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Compiled Standard Legs</span>
            <span className="metric-value">
              {plan.denominationSchedule.originalLineCount} → {plan.denominationSchedule.compiledLegCount} legs
            </span>
            <span className="metric-note">
              Bucket reuse ratio: {plan.denominationSchedule.metrics.bucketReuseRatio}× across{" "}
              {plan.denominationSchedule.metrics.afterUniqueBucketSizes} bucket size(s)
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">BSC Empirical Candidate Lift</span>
            <span className="metric-value" style={{ color: "var(--pass)" }}>
              {plan.denominationSchedule.metrics.empiricalBeforeMedianCandidates} →{" "}
              {plan.denominationSchedule.metrics.empiricalAfterMedianCandidates} deposits (
              {plan.denominationSchedule.metrics.timingCandidateGainMultiplier}×)
            </span>
            <span className="metric-note">
              At {plan.denominationSchedule.windowPreset}: {plan.denominationSchedule.metrics.empiricalAfterPctLe3Candidates}%
              spends ≤3 candidates
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Extra Gas Overhead (Trade-Off)</span>
            <span className="metric-value">
              +{formatTokenAmount(plan.denominationSchedule.metrics.extraFlatFeeOverheadWei)} USDT
            </span>
            <span className="metric-note">25 bps fee is invariant; only flat gas scales with legs</span>
          </div>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="poisson-schedule-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="poisson-schedule-caption">
              Compiled Shuffled Schedule ({plan.denominationSchedule.compiledLegCount} legs · Window{" "}
              {plan.denominationSchedule.windowPreset} · Deterministic Preview Seed)
            </caption>
            <thead>
              <tr>
                <th scope="col">Leg</th>
                <th scope="col">Parent Line / Payee</th>
                <th scope="col">Rail</th>
                <th scope="col" className="align-right">
                  Denomination Bucket
                </th>
                <th scope="col" className="align-right">
                  Schedule Offset
                </th>
                <th scope="col" className="align-right">
                  Public flatFee (Est.)
                </th>
              </tr>
            </thead>
            <tbody>
              {plan.denominationSchedule.legs.slice(0, 14).map((lg) => (
                <tr key={lg.legId}>
                  <th scope="row" className="mono">
                    #{lg.legIndex} {lg.legId}
                  </th>
                  <td data-label="Parent Line">
                    <span className="mono">{lg.parentLineId}</span> · {lg.sourcePayee}
                  </td>
                  <td data-label="Rail" className="mono">
                    {lg.method}
                  </td>
                  <td data-label="Bucket" className="mono align-right">
                    {lg.bucketLabel}
                  </td>
                  <td data-label="Schedule Offset" className="mono align-right">
                    T+{lg.offsetMinutes}m (+{lg.interArrivalMinutes}m)
                  </td>
                  <td data-label="Public flatFee" className="mono align-right">
                    {formatExactWeiDecimal(lg.estimatedPublicFlatFeeWei, 18).slice(0, 10)} USDT
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="notice notice-pass" style={{ marginBlockStart: "0.75rem", fontSize: "0.82rem" }}>
          <strong>Surplus Hygiene:</strong> {plan.denominationSchedule.keepSurplusShieldedRecommendation}
        </div>
      </section>

      {/* Data-Backed Shallow-Pool Privacy Firewall */}
      <section className="ledger-card" aria-labelledby="firewall-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="firewall-heading" className="ledger-card-title">
              Data-Backed BSC Privacy Firewall
            </h3>
            <p className="ledger-card-subtitle">
              Evaluates concrete metadata surfaces against empirical BSC mainnet Hinkal pool data (400k-block study:{" "}
              {plan.firewall.empiricalBaseline.totalTxs} txs, {plan.firewall.empiricalBaseline.avgLeavesPerDay} avg leaves/day).
            </p>
          </div>
          <div className="control-bar">
            <span className={`stamp ${plan.firewall.highCount > 0 ? "stamp-fail" : "stamp-pass"}`} data-testid="firewall-high-count">
              HIGH: {plan.firewall.highCount} · MED: {plan.firewall.mediumCount} · LOW: {plan.firewall.lowCount}
            </span>
          </div>
        </div>

        <div className="control-bar" style={{ marginBlockEnd: "0.9rem" }}>
          <button
            type="button"
            className={demoSelfAuditActive ? "btn btn-danger-active" : "btn"}
            data-testid="firewall-audit-own-demo"
            onClick={loadOwnMainnetDemoForFirewall}
          >
            Audit Our Own 2026-12-18 Mainnet Demo (Self-Check)
          </button>
          <button
            type="button"
            className="btn"
            data-testid="load-non-round-salaries"
            onClick={() => {
              setDemoSelfAuditActive(false);
              setSplitCompiledNote(null);
              setCsvText(NON_ROUND_PAYROLL_CSV);
              setSettings((prev) => ({
                ...prev,
                perLineMaxUsdt: "5000",
                totalMaxUsdt: "10000",
                depositUsdt: "6000",
                denominationSplitEnabled: true,
                windowPreset: "24h",
                publicRefundToPayer: false,
                publicTreasuryFunding: false,
                depositToFirstSpendMinutes: 1440,
                spreadMinutes: 1440,
              }));
            }}
          >
            Load Non-Round Salaries ($1,347 / $2,890) + Auto-Split
          </button>
          <button
            type="button"
            className="btn btn-subtle"
            onClick={() => {
              setDemoSelfAuditActive(false);
              setSettings((prev) => ({
                ...prev,
                publicRefundToPayer: false,
                publicTreasuryFunding: false,
                depositToFirstSpendMinutes: 1440,
                spreadMinutes: 720,
                denominationSplitEnabled: true,
                windowPreset: "24h",
              }));
            }}
          >
            Apply Hardened Timing &amp; Shielded-Surplus Profile
          </button>
        </div>

        <div className="form-grid" style={{ marginBlockEnd: "1rem" }}>
          <div className="field">
            <label htmlFor="deposit-spend-delay">Deposit → First Spend Wait (min)</label>
            <span className="field-hint">Empirical BSC 24h wait cuts ≤3 in-window candidates from 100% → 18.8%</span>
            <input
              id="deposit-spend-delay"
              type="number"
              min={0}
              max={10080}
              value={settings.depositToFirstSpendMinutes}
              onChange={(e) => update("depositToFirstSpendMinutes", Math.max(0, Number(e.target.value) || 0))}
            />
          </div>
          <div className="field">
            <label htmlFor="spread-minutes">Public Withdrawal Spread (min · Advisory)</label>
            <span className="field-hint">Planning parameter for multi-leg staggered payouts</span>
            <input
              id="spread-minutes"
              type="number"
              min={0}
              max={1440}
              value={settings.spreadMinutes}
              onChange={(e) => update("spreadMinutes", Math.max(0, Math.min(1440, Number(e.target.value) || 0)))}
            />
          </div>
          <div className="field">
            <label>
              <input
                type="checkbox"
                style={{ width: "auto", marginInlineEnd: "0.45rem" }}
                checked={settings.publicRefundToPayer}
                onChange={(e) => update("publicRefundToPayer", e.target.checked)}
              />
              Public Refund to Deposit Address
            </label>
            <span className="field-hint">Uncheck if surplus stays shielded for next period</span>
          </div>
          <div className="field">
            <label>
              <input
                type="checkbox"
                style={{ width: "auto", marginInlineEnd: "0.45rem" }}
                checked={settings.publicTreasuryFunding}
                onChange={(e) => update("publicTreasuryFunding", e.target.checked)}
              />
              Public Treasury → Period Wallet Funding
            </label>
            <span className="field-hint">True for standard public EOA funding</span>
          </div>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="firewall-table-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="firewall-table-caption">
              Active Privacy Firewall Findings ({plan.firewall.findings.length})
            </caption>
            <thead>
              <tr>
                <th scope="col">Severity / Rule</th>
                <th scope="col">What Leaks &amp; Observer</th>
                <th scope="col">BSC Mainnet Empirical Basis &amp; Mitigation</th>
              </tr>
            </thead>
            <tbody>
              {plan.firewall.findings.map((f) => (
                <tr key={f.code} className={f.severity === "HIGH" ? "row-fail" : f.severity === "MEDIUM" ? "row-warn" : undefined}>
                  <th scope="row">
                    <span className={`stamp ${f.severity === "HIGH" ? "stamp-fail" : f.severity === "MEDIUM" ? "stamp-warn" : "stamp-neutral"}`}>
                      {f.severity}
                    </span>
                    <div className="mono" style={{ fontSize: "0.74rem", marginTop: "0.3rem" }}>
                      {f.code}
                    </div>
                  </th>
                  <td data-label="What Leaks">
                    <strong>{f.title}</strong>
                    <div style={{ fontSize: "0.82rem", marginTop: "0.2rem" }}>
                      <strong>Leaks:</strong> {f.leaks}
                    </div>
                    <div style={{ fontSize: "0.78rem", color: "var(--ink-secondary)" }}>
                      <strong>Visible to:</strong> {f.visibleTo}
                    </div>
                  </td>
                  <td data-label="Evidence & Mitigation">
                    <div style={{ fontSize: "0.82rem" }}>{f.evidence}</div>
                    <div style={{ fontSize: "0.8rem", color: "var(--accent)", marginTop: "0.25rem" }}>
                      <strong>Mitigation:</strong> {f.mitigation}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Budget Caps & 6-UTXO Guardrail Controls */}
      <section className="ledger-card" aria-labelledby="caps-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="caps-heading" className="ledger-card-title">
              Budget Limits, 6-UTXO Guardrail &amp; Journal Cap Protection
            </h3>
            <p className="ledger-card-subtitle">
              Adjust caps, UTXO fragmentation, or prior journal intents to test pre-flight enforcement.
            </p>
          </div>
          <span className={`stamp ${plan.ok ? "stamp-pass" : "stamp-fail"}`} data-testid="planner-status">
            {plan.ok ? "PRE-FLIGHT OK" : "BLOCKED BY GUARDRAIL"}
          </span>
        </div>

        <div className="visually-hidden" aria-live="polite">
          {liveErrorAnnouncement}
        </div>

        <form className="form-grid" onSubmit={(e) => e.preventDefault()} noValidate>
          <div className="field">
            <label htmlFor="per-line-max">Per-Line Cap (USDT)</label>
            <span id="per-line-hint" className="field-hint">
              Every line must be &le; perLineMax
            </span>
            <input
              id="per-line-max"
              type="text"
              inputMode="decimal"
              required
              pattern="^\d+(\.\d{1,18})?$"
              value={settings.perLineMaxUsdt}
              aria-invalid={isFieldInvalid("per-line-max", settings.perLineMaxUsdt) ? "true" : "false"}
              onBlur={() => handleDecimalBlur("per-line-max", "Per-Line Cap", settings.perLineMaxUsdt)}
              onChange={(e) => update("perLineMaxUsdt", e.target.value)}
            />
          </div>

          <div className="field">
            <label htmlFor="total-max">Period Total Cap (USDT)</label>
            <span id="total-max-hint" className="field-hint">
              Enforced across prior journal intents + current lines
            </span>
            <input
              id="total-max"
              type="text"
              inputMode="decimal"
              required
              pattern="^\d+(\.\d{1,18})?$"
              value={settings.totalMaxUsdt}
              aria-invalid={isFieldInvalid("total-max", settings.totalMaxUsdt) ? "true" : "false"}
              onBlur={() => handleDecimalBlur("total-max", "Period Total Cap", settings.totalMaxUsdt)}
              onChange={(e) => update("totalMaxUsdt", e.target.value)}
            />
          </div>

          <div className="field">
            <label htmlFor="deposit-amt">Shielded Deposit Amount (USDT)</label>
            <span id="deposit-hint" className="field-hint">
              Must cover lines + fees + refund reserve
            </span>
            <input
              id="deposit-amt"
              type="text"
              inputMode="decimal"
              required
              pattern="^\d+(\.\d{1,18})?$"
              value={settings.depositUsdt}
              aria-invalid={isFieldInvalid("deposit-amt", settings.depositUsdt) ? "true" : "false"}
              onBlur={() => handleDecimalBlur("deposit-amt", "Shielded Deposit Amount", settings.depositUsdt)}
              onChange={(e) => update("depositUsdt", e.target.value)}
            />
          </div>

          <div className="field">
            <label htmlFor="utxo-count">Unspent Shielded UTXOs ({settings.unspentUtxoCount} / 6 max)</label>
            <span id="utxo-hint" className="field-hint">
              Spending halts above 6 inputs until consolidated
            </span>
            <input
              id="utxo-count"
              type="number"
              min={1}
              max={12}
              value={settings.unspentUtxoCount}
              aria-invalid={settings.unspentUtxoCount > 6 ? "true" : "false"}
              onChange={(e) => update("unspentUtxoCount", Math.max(1, Number(e.target.value) || 1))}
            />
          </div>

          <div className="field">
            <label htmlFor="prior-journal">Prior Journal Committed (USDT)</label>
            <span id="prior-hint" className="field-hint">
              Simulates prior intents preventing rerun cap bypass
            </span>
            <input
              id="prior-journal"
              type="text"
              inputMode="decimal"
              required
              pattern="^\d+(\.\d{1,18})?$"
              value={settings.priorJournalCommittedUsdt}
              aria-invalid={isFieldInvalid("prior-journal", settings.priorJournalCommittedUsdt) ? "true" : "false"}
              onBlur={() =>
                handleDecimalBlur("prior-journal", "Prior Journal Committed", settings.priorJournalCommittedUsdt)
              }
              onChange={(e) => update("priorJournalCommittedUsdt", e.target.value)}
            />
          </div>
        </form>

        <div className="control-bar" style={{ marginBlockStart: "0.9rem" }}>
          <button type="button" className="btn" onClick={() => update("unspentUtxoCount", 8)} data-testid="trigger-utxo-guard">
            Test 6-UTXO Limit (8 notes)
          </button>
          <button type="button" className="btn" onClick={() => update("priorJournalCommittedUsdt", "1500")} data-testid="trigger-journal-cap">
            Test Resend Total-Cap Bypass (+1,500 prior)
          </button>
          <button
            type="button"
            className="btn btn-subtle"
            onClick={() => {
              setDemoSelfAuditActive(false);
              setSplitCompiledNote(null);
              setSettings(DEFAULT_PLANNER_SETTINGS);
              setCsvText(DEFAULT_PAYROLL_CSV);
            }}
          >
            Reset Defaults
          </button>
        </div>

        <div className="metric-grid" style={{ marginBlockStart: "1rem" }}>
          <div className="metric-box">
            <span className="metric-label">Payroll Total</span>
            <span className="metric-value">{formatTokenAmount(plan.totalLines)} USDT</span>
            <span className="metric-note">
              {plan.lines.filter((l) => l.method === "private").length} private /{" "}
              {plan.lines.filter((l) => l.method === "public").length} public /{" "}
              {plan.lines.filter((l) => l.method === "private_routing").length} routing
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Estimated Relayer Fees</span>
            <span className="metric-value">{formatTokenAmount(plan.estimatedFees)} USDT</span>
            <span className="metric-note">~0.0205 USDT flat + 25 bps per leg</span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Deposit Headroom</span>
            <span className="metric-value" style={{ color: plan.headroom < 0n ? "var(--fail)" : "var(--pass)" }}>
              {formatTokenAmount(plan.headroom)} USDT
            </span>
            <span className="metric-note">Surplus after lines, fees &amp; reserve</span>
          </div>
          <div className="metric-box">
            <span className="metric-label">6-UTXO &amp; Journal Guard</span>
            <span
              className="metric-value"
              style={{ color: plan.utxoGuardTriggered || plan.journalCapTriggered ? "var(--fail)" : "var(--pass)" }}
            >
              {plan.utxoGuardTriggered ? "CONSOLIDATE" : plan.journalCapTriggered ? "CAP BLOCKED" : "CLEAR"}
            </span>
            <span className="metric-note">Checked before any intent is written</span>
          </div>
        </div>

        {plan.errors.length > 0 && (
          <div className="notice notice-fail" style={{ marginBlockStart: "1rem" }} role="alert">
            <strong>Pre-Flight Guardrail Refusal:</strong>
            <ul style={{ margin: "0.4rem 0 0", paddingInlineStart: "1.2rem" }}>
              {plan.errors.map((err, i) => (
                <li key={i} className="mono" style={{ fontSize: "0.8rem" }}>
                  {err}
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {/* Write-Ahead Intent Journal & Crash Recovery State Machine */}
      <section className="ledger-card" aria-labelledby="journal-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="journal-heading" className="ledger-card-title">
              Write-Ahead Intent Journal &amp; No-Double-Pay Recovery Machine
            </h3>
            <p className="ledger-card-subtitle">
              Every spend fsyncs an <span className="mono">intent</span> before broadcast. For Private Routing, the runner polls{" "}
              <span className="mono">checkScheduledStatus</span> and verifies the ERC-20 <span className="mono">Transfer</span>{" "}
              receipt before marking paid — never auto-resending on crash.
            </p>
          </div>
          <span
            className={`stamp ${plan.recoveryState.state === "unknown" ? "stamp-warn" : "stamp-pass"}`}
            data-testid="recovery-state-badge"
          >
            STATE: {plan.recoveryState.state.toUpperCase()}
          </span>
        </div>

        <div className="control-bar" role="group" aria-label="Crash recovery point selector">
          {CRASH_SCENARIOS.map((sc) => (
            <button
              key={sc.id}
              type="button"
              className={crash === sc.id ? "btn btn-active" : "btn"}
              aria-pressed={crash === sc.id}
              data-testid={`crash-${sc.id}`}
              onClick={() => setCrash(sc.id)}
            >
              {sc.label}
            </button>
          ))}
        </div>

        <div className="split-grid" style={{ marginBlockStart: "1rem" }}>
          <div>
            <div className="metric-label" style={{ marginBlockEnd: "0.4rem" }}>
              Append-Only JSONL Journal Preview (fsync&apos;d)
            </div>
            <pre className="code-block">{plan.journalPreview.join("\n")}</pre>
          </div>

          <div className={`notice ${plan.recoveryState.state === "unknown" ? "notice-warn" : "notice-pass"}`}>
            <div>
              <strong>Step {plan.recoveryState.stepId}</strong> — Auto-Resend:{" "}
              <span className="mono">DISABLED (false)</span>
            </div>
            <p style={{ margin: "0.45rem 0 0" }}>{plan.recoveryState.actionRequired}</p>
            {plan.recoveryState.cliCommand && (
              <pre className="code-block" style={{ marginBlockStart: "0.65rem" }}>
                {plan.recoveryState.cliCommand}
              </pre>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
