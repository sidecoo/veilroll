import { useMemo, useState } from "react";
import { DEFAULT_PAYROLL_CSV } from "../lib/auditor";
import { formatTokenAmount } from "../lib/manifest";
import {
  DEFAULT_PLANNER_SETTINGS,
  evaluatePayrollPlan,
  type CrashScenario,
  type PlannerSettings,
} from "../lib/planner";
import { MAINNET_DRY_RUN_PROOF } from "../data/verifiedEvidence";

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

  const plan = useMemo(() => evaluatePayrollPlan(csvText, settings, crash), [csvText, settings, crash]);

  const update = <K extends keyof PlannerSettings>(key: K, value: PlannerSettings[K]) => {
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

  return (
    <div className="panel-inner">
      {/* Execution Boundary Banner */}
      <section className="ledger-card" aria-labelledby="planner-heading">
        <div className="ledger-card-header">
          <div>
            <h2 id="planner-heading" className="ledger-card-title">
              Payroll Planner &amp; Write-Ahead Dry-Run Console
            </h2>
            <p className="ledger-card-subtitle">
              Validates CSV syntax, per-line and journal-backed total caps, Hinkal&apos;s 6-UTXO input limit, and
              crash-safe restart state transitions before any period is funded.
            </p>
          </div>
          <span className="stamp stamp-warn">SIMULATED / BROWSER PLANNER ONLY</span>
        </div>

        <div className="notice notice-warn">
          <strong>Execution Boundary:</strong> This static web terminal is strictly for payroll planning and dry-run
          inspection — it never holds private keys, never connects to Hinkal, and never broadcasts transactions. Live
          BNB Chain mainnet signing is executed exclusively through the dual-armed{" "}
          <span className="mono">veilroll</span> CLI (<span className="mono">VEILROLL_ARMED=1</span> +{" "}
          <span className="mono">&quot;armed&quot;: true</span>).
        </div>

        {/* Pre-Submission Live Mainnet Evidence Slot */}
        <div className="notice" style={{ marginBlockStart: "0.85rem" }}>
          <strong>Mainnet End-to-End Evidence Slot (Hinkal Track Requirement):</strong>{" "}
          <span className="stamp stamp-neutral" style={{ marginInline: "0.35rem" }}>
            {MAINNET_DRY_RUN_PROOF.liveSingleTxSlot.status}
          </span>{" "}
          Unsigned mainnet dry-run deposit proof is verified ({MAINNET_DRY_RUN_PROOF.calldataBytes.toLocaleString()}{" "}
          bytes <span className="mono">transact()</span> calldata to{" "}
          <span className="mono">{MAINNET_DRY_RUN_PROOF.contract}</span>,{" "}
          <span className="mono">signed: false, sent: false</span>). Pre-submission single mainnet end-to-end
          transaction hash ({MAINNET_DRY_RUN_PROOF.liveSingleTxSlot.budgetCap}) will be recorded in{" "}
          <span className="mono">evidence.json</span> once executed by ops.
        </div>
      </section>

      {/* Cap & Guardrail Controls */}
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
              aria-describedby={
                isFieldInvalid("per-line-max", settings.perLineMaxUsdt)
                  ? "per-line-hint per-line-error"
                  : "per-line-hint"
              }
              onBlur={() => handleDecimalBlur("per-line-max", "Per-Line Cap", settings.perLineMaxUsdt)}
              onChange={(e) => update("perLineMaxUsdt", e.target.value)}
            />
            <span id="per-line-error" className="field-error">
              Error: Enter a positive decimal USDT amount.
            </span>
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
              aria-describedby={
                isFieldInvalid("total-max", settings.totalMaxUsdt)
                  ? "total-max-hint total-max-error"
                  : "total-max-hint"
              }
              onBlur={() => handleDecimalBlur("total-max", "Period Total Cap", settings.totalMaxUsdt)}
              onChange={(e) => update("totalMaxUsdt", e.target.value)}
            />
            <span id="total-max-error" className="field-error">
              Error: Enter a positive decimal USDT amount.
            </span>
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
              aria-describedby={
                isFieldInvalid("deposit-amt", settings.depositUsdt)
                  ? "deposit-hint deposit-error"
                  : "deposit-hint"
              }
              onBlur={() => handleDecimalBlur("deposit-amt", "Shielded Deposit Amount", settings.depositUsdt)}
              onChange={(e) => update("depositUsdt", e.target.value)}
            />
            <span id="deposit-error" className="field-error">
              Error: Enter a positive decimal USDT amount.
            </span>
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
              aria-describedby="utxo-hint"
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
              aria-describedby={
                isFieldInvalid("prior-journal", settings.priorJournalCommittedUsdt)
                  ? "prior-hint prior-error"
                  : "prior-hint"
              }
              onBlur={() =>
                handleDecimalBlur("prior-journal", "Prior Journal Committed", settings.priorJournalCommittedUsdt)
              }
              onChange={(e) => update("priorJournalCommittedUsdt", e.target.value)}
            />
            <span id="prior-error" className="field-error">
              Error: Enter 0 or a decimal USDT amount.
            </span>
          </div>
        </form>

        <div className="control-bar" style={{ marginBlockStart: "0.9rem" }}>
          <button
            type="button"
            className="btn"
            onClick={() => update("unspentUtxoCount", 8)}
            data-testid="trigger-utxo-guard"
          >
            Test 6-UTXO Limit (8 notes)
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => update("priorJournalCommittedUsdt", "1500")}
            data-testid="trigger-journal-cap"
          >
            Test Resend Total-Cap Bypass (+1,500 prior)
          </button>
          <button
            type="button"
            className="btn btn-subtle"
            onClick={() => {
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
            <span className="metric-note">Refunded to period wallet at close</span>
          </div>
          <div className="metric-box">
            <span className="metric-label">6-UTXO &amp; Journal Guard</span>
            <span
              className="metric-value"
              style={{ color: plan.utxoGuardTriggered || plan.journalCapTriggered ? "var(--fail)" : "var(--pass)" }}
            >
              {plan.utxoGuardTriggered
                ? "CONSOLIDATE"
                : plan.journalCapTriggered
                  ? "CAP BLOCKED"
                  : "CLEAR"}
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

        <details style={{ marginBlockStart: "1rem" }}>
          <summary style={{ cursor: "pointer", fontWeight: 700, fontSize: "0.88rem", color: "var(--accent)" }}>
            Edit Draft Payroll CSV
          </summary>
          <div className="field" style={{ marginBlockStart: "0.75rem" }}>
            <label htmlFor="planner-csv">Payroll CSV Input</label>
            <textarea id="planner-csv" value={csvText} onChange={(e) => setCsvText(e.target.value)} />
          </div>
        </details>
      </section>

      {/* Write-Ahead Intent Journal & Crash Recovery State Machine */}
      <section className="ledger-card" aria-labelledby="journal-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="journal-heading" className="ledger-card-title">
              Write-Ahead Intent Journal &amp; No-Double-Pay Recovery Machine
            </h3>
            <p className="ledger-card-subtitle">
              Every spend fsyncs an <span className="mono">intent</span> with its input nullifiers before broadcast. On
              crash restart, any unresolved intent either recovers from on-chain <span className="mono">Nullified</span>{" "}
              logs or halts in <span className="mono">unknown</span> — never auto-resending.
            </p>
          </div>
          <span
            className={`stamp ${
              plan.recoveryState.state === "unknown" ? "stamp-warn" : "stamp-pass"
            }`}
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

          <div
            className={`notice ${
              plan.recoveryState.state === "unknown" ? "notice-warn" : "notice-pass"
            }`}
          >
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
