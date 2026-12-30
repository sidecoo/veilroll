import { BSC_SHALLOW_POOL_EMPIRICAL } from "@veilroll/core/src/index.js";
import { VisibilityExplorer } from "./VisibilityExplorer";
import { EvidenceAuditPage } from "./EvidenceAuditPage";

export function PublicEvidencePage() {
  return (
    <div className="panel-inner">
      {/* Architecture Boundary: Dual-Boundary CSP + Zero-Secret Companion MCP */}
      <section className="ledger-card" aria-labelledby="arch-boundary-heading">
        <div className="ledger-card-header">
          <div>
            <h2 id="arch-boundary-heading" className="ledger-card-title">
              Dual-Boundary Architecture, Visibility Matrix &amp; Mainnet Evidence
            </h2>
            <p className="ledger-card-subtitle">
              Veilroll separates live payroll execution (<span className="mono">/</span> &amp; <span className="mono">/pay</span>)
              from air-gapped offline auditing (<span className="mono">/offline.html</span> with strict{" "}
              <span className="mono">connect-src &apos;none&apos;</span>) so treasuries get one-click Hinkal payouts and
              accountants keep viewing material completely off the wire.
            </p>
          </div>
          <span className="stamp stamp-pass">DUAL-BOUNDARY CSP + ZERO-SECRET MCP</span>
        </div>

        <div className="split-grid">
          <div className="notice">
            <strong>Dual-Boundary Security Model:</strong> On <span className="mono">/</span> and{" "}
            <span className="mono">/pay</span>, an explicit allowlist CSP permits only Hinkal endpoints and public BSC RPCs
            (lazy-loading <span className="mono">@hinkal/common@0.4.2</span> on demand). On{" "}
            <span className="mono">/offline.html</span>, both HTTP <span className="mono">_headers</span> and HTML{" "}
            <span className="mono">&lt;meta&gt;</span> enforce <span className="mono">connect-src &apos;none&apos;</span> so
            accountants can verify manifests and payslips offline without ever uploading a viewing key to any web backend.
          </div>
          <div className="notice">
            <strong>Companion Zero-Secret Offline MCP (<span className="mono">@veilroll/mcp</span>):</strong> Complements{" "}
            <span className="mono">@hinkal/mcp@0.0.8</span> with a purely offline policy &amp; verification gateway exposing 5
            content-only tools (<span className="mono">veilroll_verify_bundle</span>,{" "}
            <span className="mono">veilroll_verify_payslip</span>, <span className="mono">veilroll_plan_payroll</span>,{" "}
            <span className="mono">veilroll_guard_hinkal_mcp_call</span>, and{" "}
            <span className="mono">veilroll_verify_attestation_and_delegation</span>) — enforcing budget caps, 6-UTXO limits,
            and prompt-injection quarantine with <strong>0 secrets, 0 file I/O, and 0 network calls</strong>.
          </div>
        </div>
      </section>

      <EvidenceAuditPage />
      <VisibilityExplorer />

      {/* Empirical BSC Hinkal Shallow-Pool Study */}
      <section className="ledger-card" aria-labelledby="shallow-pool-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="shallow-pool-heading" className="ledger-card-title">
              Empirical BSC Hinkal Pool Activity &amp; Timing Guidance
            </h3>
            <p className="ledger-card-subtitle">
              Measured from our local BSC mainnet Hinkal event archive (blocks{" "}
              <span className="mono">{BSC_SHALLOW_POOL_EMPIRICAL.blockRange}</span>, ~
              {BSC_SHALLOW_POOL_EMPIRICAL.spanHours}h span: {BSC_SHALLOW_POOL_EMPIRICAL.totalTxs} txs —{" "}
              {BSC_SHALLOW_POOL_EMPIRICAL.deposits} deposits, {BSC_SHALLOW_POOL_EMPIRICAL.spends} spends; full{" "}
              {BSC_SHALLOW_POOL_EMPIRICAL.fullArchiveLeaves.toLocaleString()}-leaf baseline averages ~
              {BSC_SHALLOW_POOL_EMPIRICAL.avgLeavesPerDay} leaves/day).
            </p>
          </div>
          <span className="stamp stamp-warn">EMPIRICAL MAINNET SAMPLE</span>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="shallow-table-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="shallow-table-caption">
              Candidate Deposit Observations Preceding Each Spend on BSC Mainnet Hinkal Pool (Sample Window Only)
            </caption>
            <thead>
              <tr>
                <th scope="col">Lookback Window</th>
                <th scope="col" className="align-right">
                  BSC Blocks (~0.45s/blk)
                </th>
                <th scope="col" className="align-right">
                  Spends with &le; 3 In-Window Deposits
                </th>
                <th scope="col" className="align-right">
                  Median In-Window
                </th>
                <th scope="col" className="align-right">
                  P90 In-Window
                </th>
                <th scope="col" className="align-right">
                  0-Candidate Spends (n=32)
                </th>
              </tr>
            </thead>
            <tbody>
              {BSC_SHALLOW_POOL_EMPIRICAL.windows.map((w) => (
                <tr key={w.label} className={w.pctLe3Candidates >= 65 ? "row-warn" : undefined}>
                  <th scope="row">{w.label}</th>
                  <td data-label="BSC Blocks" className="mono align-right">
                    {w.blocks.toLocaleString()}
                  </td>
                  <td data-label="<=3 In-Window" className="mono align-right">
                    <strong>{w.pctLe3Candidates.toFixed(1)}%</strong>
                  </td>
                  <td data-label="Median" className="mono align-right">
                    {w.medianCandidates}
                  </td>
                  <td data-label="P90" className="mono align-right">
                    {w.p90Candidates}
                  </td>
                  <td data-label="0-Candidate Spends" className="mono align-right">
                    {w.zeroCandidateSpends} / {BSC_SHALLOW_POOL_EMPIRICAL.spends}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p style={{ margin: "0.75rem 0 0", fontSize: "0.82rem", color: "var(--ink-secondary)" }}>
          <strong>Methodology &amp; Scope Note:</strong> {BSC_SHALLOW_POOL_EMPIRICAL.sampleMethodologyNote} In-window candidate
          counts are an observational sample (not an exact anonymity-set probability).{" "}
          {BSC_SHALLOW_POOL_EMPIRICAL.spendsWithin1hOfDepositPct}% of observed spends occurred within 1 hour of a preceding
          deposit (min delay: {BSC_SHALLOW_POOL_EMPIRICAL.nearestDepositToSpendMinBlocks} blocks ≈ 6 s).
        </p>
        <div className="notice notice-warn" style={{ marginBlockStart: "0.75rem" }}>
          <strong>Empirical Fee-Delta Observation (Our Live L001 Tx):</strong> On BSC mainnet, private transfer{" "}
          <span className="mono">L001</span> (
          <a href="https://bscscan.com/tx/0xad37a5943957863fbc88f1625c0f44b82c4ab6a7259b33127f014f8e5506ce3d" target="_blank" rel="noopener noreferrer">
            0xad37…ce3d ↗
          </a>
          ) paid <span className="mono">0.022208592119552979 USDT</span> (≈ <span className="mono">0.022208 USDT</span>) vs
          simultaneous public withdrawal <span className="mono">0.020208592119552979 USDT</span> (<span className="mono">0x2a6e…e88</span>)
          — a difference of <span className="mono">0.002000 USDT</span> (25 bps of 0.800 USDT). Veilroll&apos;s denomination
          splitter compiles arbitrary salaries into standard buckets with closed-loop <span className="mono">parentLineId</span>{" "}
          reconciliation.
        </div>
      </section>
    </div>
  );
}
