import {
  CORE_TEST_SUMMARY,
  EVIDENCE_ITEMS,
  LIVE_MAINNET_PROOF,
  MAINNET_DRY_RUN_PROOF,
  STRYKER_MUTATION_AUDIT,
} from "../data/verifiedEvidence";

const TEAM_MAINNET_TX_HASHES = new Set<string>(LIVE_MAINNET_PROOF.txs.map((t) => t.txHash.toLowerCase()));

function originLabelForEvidence(item: (typeof EVIDENCE_ITEMS)[number]): { text: string; cls: string } {
  if (item.kind === "tx") {
    if (TEAM_MAINNET_TX_HASHES.has(item.ref.toLowerCase())) {
      return { text: "TEAM-EXECUTED MAINNET", cls: "stamp-pass" };
    }
    return { text: "OBSERVED MAINNET FIXTURE", cls: "stamp-neutral" };
  }
  if (item.kind === "test") return { text: "LOCAL TEST SUITE", cls: "stamp-pass" };
  if (item.kind === "proof") return { text: "VERIFIED PROOF", cls: "stamp-pass" };
  return { text: item.kind.toUpperCase(), cls: "stamp-neutral" };
}

export function EvidenceAuditPage() {
  return (
    <div className="panel-inner">
      {/* Mainnet Transaction Registry FIRST (17 Team-Executed Mainnet Txs across 4 Separate Audit Scopes) */}
      <section className="ledger-card" aria-labelledby="mainnet-registry-heading">
        <div className="ledger-card-header">
          <div>
            <h2 id="mainnet-registry-heading" className="ledger-card-title">
              Team-Executed BSC Mainnet Transactions (17 Txs · 4 Payment Paths)
            </h2>
            <p className="ledger-card-subtitle">
              Explicitly separates four audit scopes all anchored inside one unified{" "}
              {LIVE_MAINNET_PROOF.rootCheckLeaves.toLocaleString()}-leaf Merkle root at block{" "}
              {LIVE_MAINNET_PROOF.rootCheckBlock.toLocaleString()}:{" "}
              <strong>Scope D · 2027-01-01 7-tx /pay Browser Mode A 1→3 Shielded→Shielded Payroll</strong> (
              <span className="mono">1.60 USDT</span> deposit → 125s (+276 blks) intentional delay between pool entry and first payout → <span className="mono">0.50 USDT × 3</span>{" "}
              stealth transfers with 0 public recipients exposed + 3 staggered contractor self-withdrawals, leaves #1,576/#1,578/#1,580/#1,582, 3/3 Poseidon4 matched),{" "}
              <strong>Scope C · 2026-12-31 4-tx 1→3 Batch Private Routing</strong> (
              <span className="mono">0.50 USDT × 3</span>, fresh <span className="mono">nonce=0</span> payer{" "}
              <span className="mono">0x5Fa0…4FBe</span>, leaves #1,556–#1,558),{" "}
              <strong>Scope A · 2026-12-18 4-tx Shielded Payroll</strong> (local Groth16, leaf #1,348), and{" "}
              <strong>Scope B · 2026-12-24 2-tx PR-01</strong> (<span className="mono">DepositOnChainUtxos</span>, leaf #1,466).
            </p>
          </div>
          <span className="stamp stamp-pass">17 REAL BSC MAINNET TXS</span>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="mainnet-tx-table-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="mainnet-tx-table-caption">
              Verified Team-Executed BSC Mainnet Transactions (Separate Audit Scopes)
            </caption>
            <thead>
              <tr>
                <th scope="col">Step &amp; Origin</th>
                <th scope="col">Audit Scope</th>
                <th scope="col" className="align-right">
                  Block
                </th>
                <th scope="col">Transaction Hash</th>
                <th scope="col">Exact Verified Detail</th>
              </tr>
            </thead>
            <tbody>
              {LIVE_MAINNET_PROOF.txs.map((t) => (
                <tr key={t.txHash}>
                  <th scope="row">
                    <div>{t.step}</div>
                    <span className="stamp stamp-pass" style={{ fontSize: "0.64rem", marginTop: "0.25rem" }}>
                      {t.originBadge}
                    </span>
                  </th>
                  <td data-label="Audit Scope" style={{ fontSize: "0.8rem" }}>
                    {t.auditScope}
                  </td>
                  <td data-label="Block" className="mono align-right">
                    {t.block.toLocaleString()}
                  </td>
                  <td data-label="Tx Hash" className="mono" style={{ fontSize: "0.78rem" }}>
                    <a
                      href={`https://bscscan.com/tx/${t.txHash}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      style={{ color: "var(--accent)" }}
                    >
                      {t.txHash.slice(0, 12)}…{t.txHash.slice(-8)} ↗
                    </a>
                  </td>
                  <td data-label="Exact Detail" style={{ fontSize: "0.82rem" }}>
                    {t.detail}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Verification Scorecard */}
      <section className="ledger-card" aria-labelledby="evidence-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="evidence-heading" className="ledger-card-title">
              Automated Test Suite &amp; Stryker Mutation Audit
            </h3>
            <p className="ledger-card-subtitle">
              Every proof, test suite, and on-chain BSC fixture indexed directly from root <span className="mono">evidence.json</span>.
            </p>
          </div>
          <span className="stamp stamp-pass" data-testid="mutation-score-badge">
            STRYKER {STRYKER_MUTATION_AUDIT.overallScorePct.toFixed(2)}%
          </span>
        </div>

        <div className="metric-grid">
          <div className="metric-box">
            <span className="metric-label">Backend Engine Tests</span>
            <span className="metric-value" data-testid="backend-test-summary">
              {CORE_TEST_SUMMARY.backendTotal} passed · {CORE_TEST_SUMMARY.failed} failed
            </span>
            <span className="metric-note">
              core {CORE_TEST_SUMMARY.coreTests} + audit {CORE_TEST_SUMMARY.auditTests} + runner{" "}
              {CORE_TEST_SUMMARY.runnerTests} + mcp {CORE_TEST_SUMMARY.mcpTests} ({CORE_TEST_SUMMARY.verifiedDate})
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
            <span className="metric-label">Indexed Evidence Records</span>
            <span className="metric-value" data-testid="evidence-count">
              {EVIDENCE_ITEMS.length}
            </span>
            <span className="metric-note">1:1 mirror of root evidence.json</span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Unsigned Dry-Run Calldata</span>
            <span className="metric-value">{MAINNET_DRY_RUN_PROOF.calldataBytes.toLocaleString()} bytes</span>
            <span className="metric-note">
              {MAINNET_DRY_RUN_PROOF.recomputedMatch} · {MAINNET_DRY_RUN_PROOF.commitmentSnippet}
            </span>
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

      {/* Complete Evidence List (1:1 mirror of root evidence.json with clear origin badges) */}
      <section className="ledger-card" aria-labelledby="evidence-list-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="evidence-list-heading" className="ledger-card-title">
              Verifiable Artifact Index (<span className="mono">evidence.json</span>)
            </h3>
            <p className="ledger-card-subtitle">
              Team-executed mainnet transactions are labeled separately from observed public BSC mainnet fixtures.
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
                <th scope="col">Origin / Kind</th>
                <th scope="col">Chain</th>
                <th scope="col">Reference (Hash / Repo Path)</th>
                <th scope="col">What Was Verified</th>
                <th scope="col">Timestamp (UTC)</th>
              </tr>
            </thead>
            <tbody>
              {EVIDENCE_ITEMS.map((item, idx) => {
                const badge = originLabelForEvidence(item);
                return (
                  <tr key={`${item.kind}-${item.ref}-${idx}`}>
                    <th scope="row">
                      <span className={`stamp ${badge.cls}`}>{badge.text}</span>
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
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
