import {
  CORE_TEST_SUMMARY,
  EVIDENCE_ITEMS,
  MAINNET_DRY_RUN_PROOF,
  STRYKER_MUTATION_AUDIT,
} from "../data/verifiedEvidence";

export function EvidenceAuditPage() {
  return (
    <div className="panel-inner">
      {/* Top Verification Scorecard */}
      <section className="ledger-card" aria-labelledby="evidence-heading">
        <div className="ledger-card-header">
          <div>
            <h2 id="evidence-heading" className="ledger-card-title">
              Evidence Ledger &amp; Stryker Mutation Audit
            </h2>
            <p className="ledger-card-subtitle">
              Every cryptographic proof, test suite, mainnet dry-run artifact, and on-chain BSC fixture indexed directly
              from root <span className="mono">evidence.json</span>.
            </p>
          </div>
          <span className="stamp stamp-pass" data-testid="mutation-score-badge">
            STRYKER {STRYKER_MUTATION_AUDIT.overallScorePct.toFixed(2)}%
          </span>
        </div>

        <div className="metric-grid">
          <div className="metric-box">
            <span className="metric-label">Backend Engine Tests</span>
            <span className="metric-value">
              {CORE_TEST_SUMMARY.backendTotal} / {CORE_TEST_SUMMARY.backendTotal}
            </span>
            <span className="metric-note">
              core {CORE_TEST_SUMMARY.coreTests} + audit {CORE_TEST_SUMMARY.auditTests} + runner{" "}
              {CORE_TEST_SUMMARY.runnerTests} + mcp {CORE_TEST_SUMMARY.mcpTests}
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Stryker Mutation Score</span>
            <span className="metric-value">{STRYKER_MUTATION_AUDIT.overallScorePct.toFixed(2)}%</span>
            <span className="metric-note">
              {STRYKER_MUTATION_AUDIT.totalMutants.toLocaleString()} mutants (
              {STRYKER_MUTATION_AUDIT.killedAndTimeout.toLocaleString()} killed/timeout)
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Mainnet Dry-Run Calldata</span>
            <span className="metric-value">{MAINNET_DRY_RUN_PROOF.calldataBytes.toLocaleString()} bytes</span>
            <span className="metric-note">
              {MAINNET_DRY_RUN_PROOF.recomputedMatch} · {MAINNET_DRY_RUN_PROOF.commitmentSnippet}
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Indexed Evidence Records</span>
            <span className="metric-value" data-testid="evidence-count">
              {EVIDENCE_ITEMS.length}
            </span>
            <span className="metric-note">Exact 1:1 mirror of root evidence.json</span>
          </div>
        </div>
      </section>

      {/* Stryker Per-File Mutation Breakdown */}
      <section className="ledger-card" aria-labelledby="stryker-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="stryker-heading" className="ledger-card-title">
              Stryker Per-File Mutation Score ({STRYKER_MUTATION_AUDIT.date})
            </h3>
            <p className="ledger-card-subtitle">
              Executed across 6 core modules of <span className="mono">@veilroll/audit</span> (
              {STRYKER_MUTATION_AUDIT.totalMutants.toLocaleString()} total mutants generated;{" "}
              {STRYKER_MUTATION_AUDIT.killedAndTimeout.toLocaleString()} killed + timeout,{" "}
              {STRYKER_MUTATION_AUDIT.survived} survived, {STRYKER_MUTATION_AUDIT.noCoverage} no coverage,{" "}
              {STRYKER_MUTATION_AUDIT.runtimeErrors} runtime errors).
            </p>
          </div>
          <span className="stamp stamp-pass">commitment.ts 100.00%</span>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="stryker-table-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="stryker-table-caption">Stryker Mutation Testing Results by Source File</caption>
            <thead>
              <tr>
                <th scope="col">Source File</th>
                <th scope="col">Mutation Score</th>
                <th scope="col" className="align-right">
                  Killed + Timeout
                </th>
                <th scope="col" className="align-right">
                  Survived
                </th>
                <th scope="col" className="align-right">
                  No Coverage
                </th>
              </tr>
            </thead>
            <tbody>
              {STRYKER_MUTATION_AUDIT.files.map((row) => (
                <tr key={row.file}>
                  <th scope="row" className="mono">
                    {row.file}
                  </th>
                  <td data-label="Mutation Score" className="mono">
                    <span className="score-bar-track" aria-hidden="true">
                      <span
                        className={`score-bar-fill ${row.scorePct < 92 ? "score-mid" : ""}`}
                        style={{ width: `${row.scorePct}%` }}
                      />
                    </span>
                    <strong>{row.scorePct.toFixed(2)}%</strong>
                  </td>
                  <td data-label="Killed + Timeout" className="mono align-right">
                    {row.killedAndTimeout.toLocaleString()}
                  </td>
                  <td data-label="Survived" className="mono align-right">
                    {row.survived}
                  </td>
                  <td data-label="No Coverage" className="mono align-right">
                    {row.noCoverage}
                  </td>
                </tr>
              ))}
              <tr>
                <th scope="row">All 6 Audit Modules</th>
                <td data-label="Mutation Score" className="mono">
                  <strong>{STRYKER_MUTATION_AUDIT.overallScorePct.toFixed(2)}%</strong>
                </td>
                <td data-label="Killed + Timeout" className="mono align-right">
                  <strong>{STRYKER_MUTATION_AUDIT.killedAndTimeout.toLocaleString()}</strong>
                </td>
                <td data-label="Survived" className="mono align-right">
                  <strong>{STRYKER_MUTATION_AUDIT.survived}</strong>
                </td>
                <td data-label="No Coverage" className="mono align-right">
                  <strong>{STRYKER_MUTATION_AUDIT.noCoverage}</strong>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      {/* Mainnet Dry-Run Calldata Proof */}
      <section className="ledger-card" aria-labelledby="dryrun-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="dryrun-heading" className="ledger-card-title">
              Mainnet Local-Proving Calldata Verification
            </h3>
            <p className="ledger-card-subtitle">
              Built against BSC mainnet contract via <span className="mono">returnTxData: true</span> with an ephemeral
              zero-balance wallet — nothing signed or broadcast.
            </p>
          </div>
          <span className="stamp stamp-neutral">UNSIGNED DRY-RUN PROOF</span>
        </div>

        <div className="tri-check-box">
          <div className="tri-row">
            <span className="tri-label">Target Contract (BSC Chain 56)</span>
            <span>{MAINNET_DRY_RUN_PROOF.contract}</span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Calldata Size &amp; Selector</span>
            <span>{MAINNET_DRY_RUN_PROOF.calldataBytes.toLocaleString()} bytes — transact()</span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Decoded Amount &amp; Timestamp</span>
            <span>
              {MAINNET_DRY_RUN_PROOF.depositAmount} · timeStamp = {MAINNET_DRY_RUN_PROOF.timeStamp}
            </span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Commitment Tri-Check</span>
            <span>
              calldata == decrypted note == recomputed Poseidon ({MAINNET_DRY_RUN_PROOF.commitmentSnippet},{" "}
              {MAINNET_DRY_RUN_PROOF.recomputedMatch})
            </span>
          </div>
          <div className="tri-row">
            <span className="tri-label">Proving Mode &amp; Broadcast State</span>
            <span>
              {MAINNET_DRY_RUN_PROOF.provingMode} · signed={String(MAINNET_DRY_RUN_PROOF.signed)}, sent=
              {String(MAINNET_DRY_RUN_PROOF.sent)}
            </span>
          </div>
        </div>
      </section>

      {/* Complete Evidence List (1:1 mirror of root evidence.json) */}
      <section className="ledger-card" aria-labelledby="evidence-list-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="evidence-list-heading" className="ledger-card-title">
              Verifiable Artifact Index (<span className="mono">evidence.json</span>)
            </h3>
            <p className="ledger-card-subtitle">
              Every reference below maps either to a live BSC mainnet transaction hash or an existing repository path.
            </p>
          </div>
          <span className="stamp stamp-neutral">{EVIDENCE_ITEMS.length} ITEMS</span>
        </div>

        <div
          tabIndex={0}
          role="region"
          aria-labelledby="evidence-table-caption"
          className="table-wrapper"
          data-testid="evidence-list"
        >
          <table className="data-table">
            <caption id="evidence-table-caption">Evidence Register (evidence.json)</caption>
            <thead>
              <tr>
                <th scope="col">Kind</th>
                <th scope="col">Chain</th>
                <th scope="col">Reference (Hash / Repo Path)</th>
                <th scope="col">What Was Verified</th>
                <th scope="col">Timestamp (UTC)</th>
              </tr>
            </thead>
            <tbody>
              {EVIDENCE_ITEMS.map((item, idx) => (
                <tr key={`${item.kind}-${item.ref}-${idx}`}>
                  <th scope="row">
                    <span
                      className={`stamp ${
                        item.kind === "proof" || item.kind === "test"
                          ? "stamp-pass"
                          : item.kind === "audit"
                            ? "stamp-neutral"
                            : "stamp-warn"
                      }`}
                    >
                      {item.kind}
                    </span>
                  </th>
                  <td data-label="Chain" className="mono">
                    {item.chain}
                  </td>
                  <td data-label="Reference" className="mono" style={{ wordBreak: "break-all", fontSize: "0.78rem" }}>
                    {item.ref.startsWith("0x") ? (
                      <a
                        href={`https://bscscan.com/tx/${item.ref}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        style={{ color: "var(--accent)" }}
                      >
                        {item.ref.slice(0, 14)}…{item.ref.slice(-10)}
                      </a>
                    ) : (
                      item.ref
                    )}
                  </td>
                  <td data-label="What Was Verified">{item.what}</td>
                  <td data-label="Timestamp" className="mono" style={{ whiteSpace: "nowrap", fontSize: "0.78rem" }}>
                    {item.at.replace("T", " ").replace("Z", " UTC")}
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
