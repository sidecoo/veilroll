import { useMemo, useState } from "react";
import {
  CHEAT_OPTIONS,
  DEFAULT_PAYROLL_CSV,
  applyCheatScenario,
  createSampleAuditWorld,
  reconcileOffline,
  type CheatId,
} from "../lib/auditor";
import { formatTokenAmount } from "../lib/manifest";
import { MERKLE_ROOT_PROOF } from "../data/verifiedEvidence";

function shortHex(h: string, head = 12, tail = 8): string {
  if (h.length <= head + tail + 2) return h;
  return `${h.slice(0, head)}…${h.slice(-tail)}`;
}

export function AuditorWorkbench() {
  const [csvText, setCsvText] = useState(DEFAULT_PAYROLL_CSV);
  const [activeCheat, setActiveCheat] = useState<CheatId>("none");
  const [simulateRpcLie, setSimulateRpcLie] = useState(false);

  const baseWorld = useMemo(() => createSampleAuditWorld(), []);

  const evaluation = useMemo(() => {
    const world = applyCheatScenario(baseWorld, activeCheat);
    if (simulateRpcLie) {
      world.completeness = {
        complete: false,
        dualRpcAgree: false,
        rootCheckOk: false,
        problems: [
          "tree root: rebuilt 1,339-leaf Poseidon root 0x2e827f4b…eec != tampered RPC getRootHash() 0xdead0001…9999",
          "dual-RPC mismatch between bsc-rpc.publicnode.com and bsc-dataseed.binance.org",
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

  return (
    <div className="panel-inner">
      {/* Header & Zero-Network Proof */}
      <section className="ledger-card" aria-labelledby="auditor-heading">
        <div className="ledger-card-header">
          <div>
            <h2 id="auditor-heading" className="ledger-card-title">
              Offline Auditor Workbench
            </h2>
            <p className="ledger-card-subtitle">
              Reconstructs a one-period Hinkal payer account from public BSC event logs using a read-only{" "}
              <span className="mono">nullifyingKey</span> and recomputes every private output commitment locally via
              BN254 Poseidon.
            </p>
          </div>
          <span className="stamp stamp-pass" data-testid="zero-hinkal-badge">
            Zero calls to api.hinkal.io / enclave
          </span>
        </div>

        <div className="metric-grid">
          <div className="metric-box">
            <span className="metric-label">Outbound Hinkal Calls</span>
            <span className="metric-value">0</span>
            <span className="metric-note">CSP connect-src &apos;none&apos;; no prepare* / /monitor</span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Audit Verdict</span>
            <span
              className="metric-value"
              data-testid="audit-verdict"
              style={{
                color:
                  !evaluation.ok || evaluation.report.status === "FAIL"
                    ? "var(--fail)"
                    : evaluation.report.status === "INCOMPLETE"
                      ? "var(--warn)"
                      : "var(--pass)",
              }}
            >
              {evaluation.ok ? evaluation.report.status : "CSV_ERROR"}
            </span>
            <span className="metric-note">
              {evaluation.ok
                ? `${evaluation.report.lines.filter((l) => l.verdict === "PASS").length}/${evaluation.report.lines.length} lines passed`
                : "Manifest CSV rejected"}
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Conservation Delta</span>
            <span className="metric-value">
              {evaluation.ok ? `${evaluation.report.conservation.difference.toString()} wei` : "—"}
            </span>
            <span className="metric-note">Opening + Inflows − Outflows − Closing</span>
          </div>
          <div className="metric-box">
            <span className="metric-label">BSC Coverage Window</span>
            <span className="metric-value">139,919,505–140,053,520</span>
            <span className="metric-note">Simulated payroll anchored to real BSC tx shapes</span>
          </div>
        </div>
      </section>

      {/* One-Click 5 Cheat Injection Controls */}
      <section className="ledger-card" aria-labelledby="cheat-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="cheat-heading" className="ledger-card-title">
              Tamper Injection &amp; Reconciliation Testbed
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

        <div className="control-bar" role="group" aria-label="Cheat injection presets">
          {CHEAT_OPTIONS.map((opt) => {
            const selected = activeCheat === opt.id;
            const cls = selected
              ? opt.id === "none"
                ? "btn btn-active"
                : "btn btn-danger-active"
              : "btn";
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
        </div>

        <div
          className={`notice ${activeCheat === "none" ? "notice-pass" : "notice-fail"}`}
          style={{ marginBlockStart: "0.9rem" }}
          role="status"
          aria-live="polite"
        >
          <strong>Active Scenario ({activeCheatMeta.shortTag}):</strong> {activeCheatMeta.description}
        </div>

        {!evaluation.ok && (
          <div className="notice notice-fail" style={{ marginBlockStart: "0.9rem" }} role="alert">
            <strong>Strict RFC 4180 CSV Rejection:</strong> {evaluation.error}
          </div>
        )}

        {evaluation.ok && (
          <>
            {evaluation.report.reasons.length > 0 && (
              <div className="notice notice-fail" style={{ marginBlockStart: "0.9rem" }} role="alert">
                <strong>Audit Failure Diagnostics ({evaluation.report.reasons.length}):</strong>
                <ul style={{ margin: "0.4rem 0 0", paddingInlineStart: "1.2rem" }}>
                  {evaluation.report.reasons.map((r, idx) => (
                    <li key={idx} className="mono" style={{ fontSize: "0.8rem" }}>
                      {r}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {/* Line-by-line Reconciliation Table */}
            <div
              tabIndex={0}
              role="region"
              aria-labelledby="reconcile-table-caption"
              className="table-wrapper"
              style={{ marginBlockStart: "1rem" }}
            >
              <table className="data-table">
                <caption id="reconcile-table-caption">
                  Line-by-Line Payroll Reconciliation &amp; Poseidon Commitment Tri-Check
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
                    <th scope="col">Cryptographic Proof / Diagnostic</th>
                  </tr>
                </thead>
                <tbody>
                  {evaluation.report.lines.map((line) => (
                    <tr
                      key={line.lineId}
                      className={
                        line.verdict === "FAIL"
                          ? "row-fail"
                          : line.verdict === "INCOMPLETE"
                            ? "row-warn"
                            : undefined
                      }
                      data-testid={`line-row-${line.lineId}`}
                    >
                      <th scope="row" className="mono">
                        #{line.seq} {line.lineId}
                      </th>
                      <td data-label="Payee">{line.payee}</td>
                      <td data-label="Rail">
                        <span className="mono">{line.method}</span>
                      </td>
                      <td data-label="Amount (USDT)" className="mono align-right">
                        {formatTokenAmount(line.amount)}
                      </td>
                      <td data-label="Verdict">
                        <span
                          className={`stamp ${
                            line.verdict === "PASS"
                              ? "stamp-pass"
                              : line.verdict === "FAIL"
                                ? "stamp-fail"
                                : "stamp-warn"
                          }`}
                          data-testid={`line-verdict-${line.lineId}`}
                        >
                          {line.verdict}
                        </span>
                      </td>
                      <td data-label="Proof / Diagnostic">
                        {line.txHash && (
                          <div className="mono" style={{ fontSize: "0.76rem", color: "var(--ink-secondary)" }}>
                            tx: {shortHex(line.txHash, 14, 10)}
                          </div>
                        )}
                        {line.reasons.map((why, i) => (
                          <div key={i} style={{ color: "var(--fail)", fontWeight: 600, fontSize: "0.82rem" }}>
                            {why}
                          </div>
                        ))}
                        {line.triCheck && (
                          <div className={`tri-check-box ${line.triCheck.matched ? "" : "tri-fail"}`}>
                            <div className="tri-row">
                              <span className="tri-label">Calldata Commitment</span>
                              <span>{shortHex(line.triCheck.calldataCommitment, 16, 10)}</span>
                            </div>
                            <div className="tri-row">
                              <span className="tri-label">Decrypted Note</span>
                              <span>{shortHex(line.triCheck.decryptedCommitment, 16, 10)}</span>
                            </div>
                            <div className="tri-row">
                              <span className="tri-label">Recomputed Poseidon4</span>
                              <span>{shortHex(line.triCheck.recomputedCommitment, 16, 10)}</span>
                            </div>
                            <div className="tri-row">
                              <span className="tri-label">Stealth / Timestamp</span>
                              <span>
                                {shortHex(line.triCheck.stealthAddress, 12, 6)} @ ts={line.triCheck.timeStamp} (
                                {line.triCheck.matched ? "EXACT MATCH" : "MISMATCH"})
                              </span>
                            </div>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Non-Payroll Outflow Findings */}
            {evaluation.report.nonPayroll.length > 0 && (
              <div
                tabIndex={0}
                role="region"
                aria-labelledby="non-payroll-caption"
                className="table-wrapper"
                style={{ marginBlockStart: "1rem" }}
              >
                <table className="data-table">
                  <caption id="non-payroll-caption">Non-Payroll Outflows Caught by Conservation</caption>
                  <thead>
                    <tr>
                      <th scope="col">Kind</th>
                      <th scope="col" className="align-right">
                        Amount (USDT)
                      </th>
                      <th scope="col">Tx Hash</th>
                      <th scope="col">Finding</th>
                    </tr>
                  </thead>
                  <tbody>
                    {evaluation.report.nonPayroll.map((np, i) => (
                      <tr key={i} className="row-fail">
                        <th scope="row" className="mono">
                          {np.kind}
                        </th>
                        <td data-label="Amount (USDT)" className="mono align-right">
                          {formatTokenAmount(np.amount)}
                        </td>
                        <td data-label="Tx Hash" className="mono">
                          {shortHex(np.txHash, 14, 10)}
                        </td>
                        <td data-label="Finding">{np.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* Conservation Summary & Report Hashes */}
            <div className="split-grid" style={{ marginBlockStart: "1rem" }}>
              <div className="ledger-card" style={{ padding: "1rem" }}>
                <h4 style={{ margin: "0 0 0.65rem", fontFamily: "var(--font-serif)" }}>
                  Per-Token Wei Conservation (USDT)
                </h4>
                <div className="tri-check-box">
                  <div className="tri-row">
                    <span className="tri-label">Shielded Deposit Inflow</span>
                    <span>{formatTokenAmount(evaluation.report.conservation.inflows)} USDT</span>
                  </div>
                  <div className="tri-row">
                    <span className="tri-label">Verified Payroll Lines</span>
                    <span>{formatTokenAmount(evaluation.report.conservation.linePaid)} USDT</span>
                  </div>
                  <div className="tri-row">
                    <span className="tri-label">Relayer Fees</span>
                    <span>{formatTokenAmount(evaluation.report.conservation.fees)} USDT</span>
                  </div>
                  <div className="tri-row">
                    <span className="tri-label">Refund to Payer Identity</span>
                    <span>{formatTokenAmount(evaluation.report.conservation.refunds)} USDT</span>
                  </div>
                  <div className="tri-row">
                    <span className="tri-label">Non-Payroll Outflows</span>
                    <span style={{ color: evaluation.report.conservation.nonPayroll > 0n ? "var(--fail)" : undefined }}>
                      {formatTokenAmount(evaluation.report.conservation.nonPayroll)} USDT
                    </span>
                  </div>
                  <div className="tri-row">
                    <span className="tri-label">Closing Shielded Balance</span>
                    <span>{formatTokenAmount(evaluation.report.conservation.closing)} USDT</span>
                  </div>
                  <div className="tri-row" style={{ borderTop: "1px solid var(--rule)", paddingTop: "0.3rem" }}>
                    <span className="tri-label">Exact Wei Difference</span>
                    <span>{evaluation.report.conservation.difference.toString()} wei</span>
                  </div>
                </div>
              </div>

              <div className="ledger-card" style={{ padding: "1rem" }}>
                <h4 style={{ margin: "0 0 0.65rem", fontFamily: "var(--font-serif)" }}>
                  Deterministic Audit Digest
                </h4>
                <div className="tri-check-box">
                  <div>
                    <div className="tri-label">Manifest Merkle Root (keccak256 veilroll/v1)</div>
                    <div className="hash-pill">{evaluation.report.manifestRoot}</div>
                  </div>
                  <div style={{ marginTop: "0.35rem" }}>
                    <div className="tri-label">Canonical Report SHA-256</div>
                    <div className="hash-pill">{evaluation.report.reportHash}</div>
                  </div>
                </div>
              </div>
            </div>
          </>
        )}

        {/* Editable Payroll Manifest CSV */}
        <details style={{ marginBlockStart: "1rem" }}>
          <summary style={{ cursor: "pointer", fontWeight: 700, fontSize: "0.88rem", color: "var(--accent)" }}>
            Inspect or Edit Payroll Manifest CSV (RFC 4180 strict parser)
          </summary>
          <div className="field" style={{ marginBlockStart: "0.75rem" }}>
            <label htmlFor="auditor-csv-input">Signed Payroll Manifest CSV</label>
            <span id="auditor-csv-hint" className="field-hint">
              Columns: seq,lineId,payee,method,address,token,amount,memo,salt — edit any amount or address to verify
              immediate FAIL detection.
            </span>
            <textarea
              id="auditor-csv-input"
              value={csvText}
              aria-describedby="auditor-csv-hint"
              onChange={(e) => setCsvText(e.target.value)}
            />
          </div>
        </details>
      </section>

      {/* BSC Mainnet Hinkal Merkle Root Reconstruction Proof */}
      <section className="ledger-card" aria-labelledby="merkle-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="merkle-heading" className="ledger-card-title">
              BSC Mainnet Hinkal Merkle Root Reconstruction Evidence
            </h3>
            <p className="ledger-card-subtitle">
              Rebuilt from leaf 0 to 1,338 using Hinkal&apos;s dynamic-height Poseidon tree and compared against on-chain{" "}
              <span className="mono">getRootHash()</span> and <span className="mono">m_index()</span> across two
              independent BSC RPCs.
            </p>
          </div>
          <button
            type="button"
            className={simulateRpcLie ? "btn btn-danger-active" : "btn"}
            aria-pressed={simulateRpcLie}
            onClick={() => setSimulateRpcLie((v) => !v)}
          >
            {simulateRpcLie ? "Restore Verified Dual-RPC Root" : "Simulate Lying RPC (INCOMPLETE)"}
          </button>
        </div>

        <div className="metric-grid">
          <div className="metric-box">
            <span className="metric-label">Rebuilt Leaf Count</span>
            <span className="metric-value">{MERKLE_ROOT_PROOF.totalLeaves.toLocaleString()} leaves</span>
            <span className="metric-note">
              {MERKLE_ROOT_PROOF.historicalLeaves.toLocaleString()} archive + {MERKLE_ROOT_PROOF.tailLeaves} live tail
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Check Block Height</span>
            <span className="metric-value">{MERKLE_ROOT_PROOF.blockNumber.toLocaleString()}</span>
            <span className="metric-note">Hinkal BSC {shortHex(MERKLE_ROOT_PROOF.contract, 10, 6)}</span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Dual-RPC Agreement</span>
            <span className="metric-value" style={{ color: simulateRpcLie ? "var(--warn)" : "var(--pass)" }}>
              {simulateRpcLie ? "MISMATCH" : "100% MATCH"}
            </span>
            <span className="metric-note">
              {simulateRpcLie ? "Report locked to INCOMPLETE" : "getRootHash() & m_index() identical"}
            </span>
          </div>
        </div>

        <div
          tabIndex={0}
          role="region"
          aria-labelledby="merkle-table-caption"
          className="table-wrapper"
          style={{ marginBlockStart: "1rem" }}
        >
          <table className="data-table">
            <caption id="merkle-table-caption">On-Chain Root Comparison at Block 140,053,520</caption>
            <thead>
              <tr>
                <th scope="col">Source</th>
                <th scope="col">Leaf Count</th>
                <th scope="col">Poseidon Root Hash</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th scope="row">Local Rebuilt Tree (verify-root.ts)</th>
                <td data-label="Leaf Count" className="mono">
                  1,339
                </td>
                <td data-label="Poseidon Root Hash" className="mono">
                  {MERKLE_ROOT_PROOF.computedRoot}
                </td>
                <td data-label="Status">
                  <span className="stamp stamp-neutral">REFERENCE</span>
                </td>
              </tr>
              {MERKLE_ROOT_PROOF.endpoints.map((ep, idx) => {
                const tampered = simulateRpcLie && idx === 1;
                return (
                  <tr key={ep.url} className={tampered ? "row-warn" : undefined}>
                    <th scope="row">
                      {ep.name} <span className="mono" style={{ fontWeight: 400, fontSize: "0.76rem" }}>({ep.url.replace("https://", "")})</span>
                    </th>
                    <td data-label="Leaf Count" className="mono">
                      {tampered ? "1,338 (dropped 1)" : ep.mIndexLeaves.toLocaleString()}
                    </td>
                    <td data-label="Poseidon Root Hash" className="mono">
                      {tampered
                        ? "0xdead000147104e971486cb02e331adf7fef6b6af521c6955cd5484ef96579999"
                        : ep.onChainRoot}
                    </td>
                    <td data-label="Status">
                      <span className={`stamp ${tampered ? "stamp-warn" : "stamp-pass"}`}>
                        {tampered ? "INCOMPLETE" : "100% MATCH"}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <p style={{ margin: "0.75rem 0 0", fontSize: "0.82rem", color: "var(--ink-secondary)" }}>
          Historical baseline: leaves 0–1,336 (blocks {MERKLE_ROOT_PROOF.historicalBlockRange}) plus tail leaves at
          blocks {MERKLE_ROOT_PROOF.tailBlocks.map((b) => b.toLocaleString()).join(" &amp; ")}. Earlier 1,337-leaf
          snapshot pinned in <span className="mono">packages/audit/test/merkle.test.ts</span>:{" "}
          <span className="mono">{shortHex(MERKLE_ROOT_PROOF.pinnedSnapshot1337.root, 16, 8)}</span> at block{" "}
          {MERKLE_ROOT_PROOF.pinnedSnapshot1337.blockNumber.toLocaleString()}.
        </p>
      </section>
    </div>
  );
}
