import { BSC_SHALLOW_POOL_EMPIRICAL } from "@veilroll/core/src/index.js";
import { VisibilityExplorer } from "./VisibilityExplorer";
import { EvidenceAuditPage } from "./EvidenceAuditPage";

export function PublicEvidencePage() {
  return (
    <div className="panel-inner">
      {/* Architecture Boundary: Why Strict connect-src 'none' + Zero-Secret MCP */}
      <section className="ledger-card" aria-labelledby="arch-boundary-heading">
        <div className="ledger-card-header">
          <div>
            <h2 id="arch-boundary-heading" className="ledger-card-title">
              Public Perspective, Architecture Isolation &amp; Empirical Evidence
            </h2>
            <p className="ledger-card-subtitle">
              What a public BSC observer can and cannot see — plus why Veilroll keeps the browser strictly air-gapped (
              <span className="mono">connect-src &apos;none&apos;</span>) and keeps <span className="mono">@veilroll/mcp</span>{" "}
              strictly zero-secret.
            </p>
          </div>
          <span className="stamp stamp-pass">AIR-GAPPED BROWSER + ZERO-SECRET MCP</span>
        </div>

        <div className="split-grid">
          <div className="notice">
            <strong>Why Zero Outbound Browser Requests (Strict CSP):</strong> Apps that query BSC RPCs or{" "}
            <span className="mono">api.hinkal.io</span> directly from the browser expose the auditor&apos;s IP address and
            query patterns to third-party RPC/enclave operators. Veilroll enforces{" "}
            <span className="mono">connect-src &apos;none&apos;</span> in <span className="mono">_headers</span> so sensitive
            manifests and contractor slips never leave the device; dual-RPC scanning runs exclusively in the local CLI (
            <span className="mono">npm run audit:live</span>, optional <span className="mono">HTTPS_PROXY</span>).
          </div>
          <div className="notice">
            <strong>Why Zero-Secret Offline MCP (<span className="mono">@veilroll/mcp</span>):</strong> Official{" "}
            <span className="mono">@hinkal/mcp@0.0.8</span> uses a server-side custodial wallet, and hot-wallet agent MCPs store
            spending keys in plaintext environment variables. <span className="mono">@veilroll/mcp</span> exposes 5 purely
            offline tools (<span className="mono">veilroll_verify_bundle</span>,{" "}
            <span className="mono">veilroll_verify_payslip</span>, <span className="mono">veilroll_plan_payroll</span>,{" "}
            <span className="mono">veilroll_guard_hinkal_mcp_call</span> for{" "}
            <span className="mono">@hinkal/mcp@0.0.8</span> policy/flatFee gating, and{" "}
            <span className="mono">veilroll_verify_attestation_and_delegation</span>) with{" "}
            <strong>0 secrets, 0 file I/O, and 0 network calls</strong> (enforced by esbuild dependency-graph &amp; runtime
            network-blocking tests).
          </div>
        </div>
      </section>

      {/* Empirical BSC Hinkal Shallow-Pool Linkability Study */}
      <section className="ledger-card" aria-labelledby="shallow-pool-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="shallow-pool-heading" className="ledger-card-title">
              Empirical BSC Hinkal Shallow-Pool Linkability Study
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
          <span className="stamp stamp-warn">EMPIRICAL MAINNET DATA</span>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="shallow-table-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="shallow-table-caption">
              Candidate Deposit Set Size Preceding Each Spend on BSC Mainnet Hinkal Pool
            </caption>
            <thead>
              <tr>
                <th scope="col">Lookback Window</th>
                <th scope="col" className="align-right">
                  BSC Blocks (~0.45s/blk)
                </th>
                <th scope="col" className="align-right">
                  Spends with &le; 3 Candidate Deposits
                </th>
                <th scope="col" className="align-right">
                  Median Candidates
                </th>
                <th scope="col" className="align-right">
                  P90 Candidates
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
                  <td data-label="<=3 Candidates" className="mono align-right">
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
          <strong>Methodology &amp; Zero-Candidate Disclosure:</strong> {BSC_SHALLOW_POOL_EMPIRICAL.sampleMethodologyNote}{" "}
          {BSC_SHALLOW_POOL_EMPIRICAL.spendsWithin1hOfDepositPct}% of observed spends occurred within 1 hour of a preceding deposit
          (min delay: {BSC_SHALLOW_POOL_EMPIRICAL.nearestDepositToSpendMinBlocks} blocks ≈ 6 s).
        </p>
        <div className="notice notice-warn" style={{ marginBlockStart: "0.75rem" }}>
          <strong>Self-Demonstrated Mainnet Fee Inversion (Our Own Live L001 Tx):</strong> On BSC mainnet, Hinkal sets{" "}
          <span className="mono">variableRate = 0</span> and embeds its 25 bps surcharge inside the public{" "}
          <span className="mono">flatFee</span>. On our own live proof, private transfer <span className="mono">L001</span> (
          <a href="https://bscscan.com/tx/0xad37a5943957863fbc88f1625c0f44b82c4ab6a7259b33127f014f8e5506ce3d" target="_blank" rel="noopener noreferrer">
            0xad37…ce3d ↗
          </a>
          ) paid <span className="mono">0.022208 USDT</span> vs simultaneous public baseline <span className="mono">0.020208 USDT</span>{" "}
          (<span className="mono">0x2a6e…e88</span>) → subtracting the baseline yields{" "}
          <span className="mono">0.0020 / 0.0025 = 0.800 USDT exact</span>. Split private payouts into standard denominations to
          mitigate fee-delta leakage.
        </div>
      </section>

      <VisibilityExplorer />
      <EvidenceAuditPage />
    </div>
  );
}
