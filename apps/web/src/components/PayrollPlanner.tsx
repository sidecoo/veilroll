import { useMemo, useState } from "react";
import { formatExactWeiDecimal, formatTokenAmount, type DelayWindowPreset } from "@veilroll/core/src/index.js";
import { DEFAULT_PAYROLL_CSV, NON_ROUND_PAYROLL_CSV } from "../lib/auditor";
import {
  hasInjectedEthereum,
  signAuditManifestZeroNetwork,
  type SignedManifestResult,
  type SignerMode,
} from "../lib/eip191Signer";
import {
  DEFAULT_PLANNER_SETTINGS,
  MAINNET_DEMO_PLANNER_SETTINGS,
  evaluatePayrollPlan,
  type CrashScenario,
  type PlannerSettings,
} from "../lib/planner";
import { MAINNET_AUDIT_BUNDLE_2026_12_18 } from "../data/mainnetProofBundle";
import { LIVE_MAINNET_PROOF } from "../data/verifiedEvidence";

const DELAY_WINDOWS: DelayWindowPreset[] = ["15m", "30m", "1h", "24h"];

const CRASH_SCENARIOS: { id: CrashScenario; label: string }[] = [
  { id: "clean", label: "Normal Completion" },
  { id: "crash_before_send", label: "Crash 1: Before Send" },
  { id: "crash_after_send_landed", label: "Crash 2: After Send (Landed)" },
  { id: "crash_after_send_uncertain", label: "Crash 3: Timeout (Unknown)" },
];

export function PayrollPlanner() {
  const [csvText, setCsvText] = useState(DEFAULT_PAYROLL_CSV);
  const [settings, setSettings] = useState<PlannerSettings>(DEFAULT_PLANNER_SETTINGS);
  const [crash, setCrash] = useState<CrashScenario>("clean");
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const [liveErrorAnnouncement, setLiveErrorAnnouncement] = useState("");
  const [demoSelfAuditActive, setDemoSelfAuditActive] = useState(false);
  const [signedManifest, setSignedManifest] = useState<SignedManifestResult | null>(null);
  const [signingBusy, setSigningBusy] = useState(false);
  const [signingError, setSigningError] = useState<string | null>(null);

  const plan = useMemo(() => evaluatePayrollPlan(csvText, settings, crash), [csvText, settings, crash]);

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
  };

  return (
    <div className="panel-inner">
      {/* Execution Boundary & Completed Mainnet Proof */}
      <section className="ledger-card" aria-labelledby="planner-heading">
        <div className="ledger-card-header">
          <div>
            <h2 id="planner-heading" className="ledger-card-title">
              Payer Pre-Flight Planner, Shallow-Pool Firewall &amp; Crash-Safe Runner
            </h2>
            <p className="ledger-card-subtitle">
              Validates RFC 4180 CSV syntax, per-line and journal-backed caps, Hinkal&apos;s 6-UTXO circuit limit, empirical
              shallow-pool privacy leakages, and no-double-pay crash recovery before any period is funded.
            </p>
          </div>
          <span className="stamp stamp-pass" data-testid="payer-zero-network-signer-badge">
            ZERO-NETWORK EIP-191 SIGNER (NO RPC / NO BROADCAST)
          </span>
        </div>

        <div className="notice notice-pass" data-testid="mainnet-proof-completed-banner">
          <strong>Live BSC Mainnet End-to-End Proof Completed (4/4 Hinkal Patterns · 6 Real Mainnet Txs):</strong>{" "}
          <span className="stamp stamp-pass" style={{ marginInline: "0.35rem" }}>
            {LIVE_MAINNET_PROOF.status}
          </span>{" "}
          Executed 6 real BSC Mainnet transactions via dual-armed CLI (<span className="mono">VEILROLL_ARMED=1</span> +{" "}
          <span className="mono">generateProofRemotely: false</span>) covering 4-tx payroll ({LIVE_MAINNET_PROOF.period}) + 2-tx
          Private Routing (<span className="mono">depositAndWithdraw</span>, $0.0452 net fee) and reconciled offline with{" "}
          <strong>0 Hinkal API calls</strong>, <strong>0 wei delta</strong>, and{" "}
          <strong>{LIVE_MAINNET_PROOF.rootCheckLeaves.toLocaleString()}-leaf on-chain Merkle root match</strong> at block{" "}
          {LIVE_MAINNET_PROOF.rootCheckBlock.toLocaleString()}.{" "}
          <span className="mono" style={{ fontSize: "0.78rem" }}>
            {LIVE_MAINNET_PROOF.txs.map((t, i) => (
              <span key={t.txHash}>
                {i > 0 ? " · " : ""}
                <a href={`https://bscscan.com/tx/${t.txHash}`} target="_blank" rel="noopener noreferrer">
                  {t.txHash.slice(0, 10)}… ↗
                </a>
              </span>
            ))}
          </span>
        </div>
      </section>

      {/* Zero-Network In-Browser EIP-191 Payroll Manifest Signer (Strict CSP connect-src 'none' Intact) */}
      <section className="ledger-card" aria-labelledby="eip191-signer-heading" data-testid="eip191-manifest-signer">
        <div className="ledger-card-header">
          <div>
            <h3 id="eip191-signer-heading" className="ledger-card-title">
              Zero-Network In-Browser EIP-191 Payroll Manifest Signer (<span className="mono">veilroll/v1/audit</span>)
            </h3>
            <p className="ledger-card-subtitle">
              Sign the pre-payment <span className="mono">AuditEnvelope</span> directly in the browser via{" "}
              <span className="mono">window.ethereum</span> (<span className="mono">personal_sign</span> over local EIP-1193 IPC —
              <strong>0 fetch/XHR/WebSocket calls</strong>, strict CSP <span className="mono">connect-src &apos;none&apos;</span>{" "}
              100% intact) or test immediately with an offline ephemeral key.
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
              : "READY TO SIGN OFFLINE"}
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
            Sign Manifest with Wallet (personal_sign · 0 Network)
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
              : "no wallet extension detected (use Ephemeral Demo Key to verify full EIP-191 flow offline)"}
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
              <span className="mono">{signedManifest.envelope.signature.slice(0, 34)}…{signedManifest.envelope.signature.slice(-16)}</span>
            </div>
          </div>
        )}
      </section>

      {/* Data-Backed Shallow-Pool Privacy Firewall (No Fake 0-100 Score!) */}
      <section className="ledger-card" aria-labelledby="firewall-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="firewall-heading" className="ledger-card-title">
              Data-Backed BSC Shallow-Pool Privacy Firewall (No Synthetic Scores)
            </h3>
            <p className="ledger-card-subtitle">
              Evaluates concrete leakage surfaces against empirical BSC mainnet Hinkal pool data (400k-block study:{" "}
              {plan.firewall.empiricalBaseline.totalTxs} txs, {plan.firewall.empiricalBaseline.avgLeavesPerDay} avg leaves/day).
              Intentionally reports concrete observers &amp; mitigations instead of a misleading 0–100 score.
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
            Audit Our Own 2026-12-18 Mainnet Demo (Self-Red-Flag)
          </button>
          <button
            type="button"
            className="btn"
            data-testid="load-non-round-salaries"
            onClick={() => {
              setDemoSelfAuditActive(false);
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
            <span className="field-hint">Empirical BSC 24h wait cuts ≤3 candidates from 100% → 18.8%</span>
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
            <span className="field-hint">Planning parameter only (runner CLI does not sleep/schedule automatically)</span>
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

      {/* Anti-25 bps flatFee Fixed-Denomination Auto-Splitter & Poisson Randomized Delay Compiler */}
      <section className="ledger-card" aria-labelledby="splitter-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="splitter-heading" className="ledger-card-title">
              Anti-25 bps <span className="mono">flatFee</span> Denomination Splitter &amp; Poisson Randomized Scheduler
            </h3>
            <p className="ledger-card-subtitle">
              Mitigates single-transaction BSC mainnet <span className="mono">flatFee</span> salary inversion (proven on{" "}
              <span className="mono">L001</span>, <span className="mono">0xad37…ce3d</span>) by decomposing arbitrary private
              salaries into standard denomination buckets (<span className="mono">{plan.denominationSchedule.bucketsUsedLabels.join(" / ")} USDT</span>)
              shuffled across Hinkal&apos;s <span className="mono">15m / 30m / 1h / 24h</span> randomized delay presets (advisory plan; multi-payee mixing required against leg summation).
            </p>
          </div>
          <span
            className={`stamp ${settings.denominationSplitEnabled && plan.denominationSchedule.metrics.multiPayeeMixingAchieved ? "stamp-pass" : "stamp-warn"}`}
            data-testid="splitter-inversion-badge"
          >
            1-TX SALARY INVERSION: {plan.denominationSchedule.metrics.singleTxExactSalaryExposedBeforePct}% →{" "}
            {settings.denominationSplitEnabled
              ? `${plan.denominationSchedule.metrics.singleTxExactSalaryExposedAfterPct}% (ADVISORY SPLIT)`
              : `${plan.denominationSchedule.metrics.singleTxExactSalaryExposedBeforePct}% (SPLIT OFF)`}
          </span>
        </div>

        <div className="control-bar" style={{ marginBlockEnd: "0.9rem" }} role="group" aria-label="Poisson delay window selector">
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
            Poisson Window:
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
        </div>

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
              {plan.denominationSchedule.metrics.multiPayeeMixingAchieved ? "ACTIVE ≥2 payees" : "NEEDS ≥2 payees + ≥1h"}; live CLI pays signed manifest)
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
              Compiled Shuffled Poisson Schedule ({plan.denominationSchedule.compiledLegCount} legs · Window{" "}
              {plan.denominationSchedule.windowPreset} · Deterministic Seed)
            </caption>
            <thead>
              <tr>
                <th scope="col">Leg</th>
                <th scope="col">Source Line</th>
                <th scope="col">Rail</th>
                <th scope="col" className="align-right">
                  Denomination Bucket
                </th>
                <th scope="col" className="align-right">
                  Poisson Offset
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
                  <td data-label="Source Line">{lg.sourcePayee}</td>
                  <td data-label="Rail" className="mono">
                    {lg.method}
                  </td>
                  <td data-label="Bucket" className="mono align-right">
                    {lg.bucketLabel}
                  </td>
                  <td data-label="Poisson Offset" className="mono align-right">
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
              {plan.lines.filter((l) => l.method === "public").length} public
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Estimated Relayer Fees</span>
            <span className="metric-value">{formatTokenAmount(plan.estimatedFees)} USDT</span>
            <span className="metric-note">0.0205 USDT flat + 25 bps per leg</span>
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
              Every spend fsyncs an <span className="mono">intent</span> before broadcast. On crash restart, unresolved
              intents either recover from BSC <span className="mono">Nullified</span> logs or halt in{" "}
              <span className="mono">unknown</span> — never auto-resending.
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
