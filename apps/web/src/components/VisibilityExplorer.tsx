import { useState } from "react";
import { MAINNET_EXPOSURE_SLICE, VISIBILITY_DATA, type VisibilityFact } from "../data/verifiedEvidence";

const ACTOR_LABELS: Record<string, { title: string; roleTag: string; summary: string }> = {
  public: {
    title: "Public Observer",
    roleTag: "BSC CHAIN READER",
    summary:
      "Sees the payer's public deposit, public-address withdrawals, and raw NewCommitment/Nullified counts — cannot see private contractor addresses, private amounts, payroll headcount, or full manifest.",
  },
  contractor: {
    title: "Contractor A",
    roleTag: "SINGLE PAYEE",
    summary:
      "Receives an isolated payslip with one line, its 32-byte salt, a Merkle proof, and a contractor-only signature omitting payroll total and headcount. Sees only their own payout.",
  },
  auditor: {
    title: "Auditor (Viewing Key)",
    roleTag: "READ-ONLY RECONCILER",
    summary:
      "Holds the one-period viewing key (nullifyingKey) and the pre-payment signed manifest. Reconstructs every note and verifies private recipients via Poseidon commitment recomputation — cannot spend funds.",
  },
  payer: {
    title: "Payer Treasury",
    roleTag: "PERIOD OPERATOR",
    summary:
      "Uses a fresh single-period EVM wallet never reused after close. Signs the audit manifest before funding so lines cannot be edited retroactively.",
  },
  "Hinkal relayer": {
    title: "Hinkal Relayer",
    roleTag: "FEE & RELAY OPERATOR",
    summary:
      "Receives ZK proof, commitment-validation data, fee metadata, and client IP for relayed spends; sees public withdrawal recipients and relayer fees, not the full payroll manifest.",
  },
  "Hinkal enclave": {
    title: "Hinkal Enclave",
    roleTag: "CRITICAL TRUST BOUNDARY",
    summary:
      "Candid disclosure: @hinkal/common encryptDecryptUtxo seals every output note to BOTH the recipient's public key AND Hinkal's ENCLAVE_PUBKEY. Even with local proving (generateProofRemotely: false), whoever controls the enclave key can decrypt every note.",
  },
};

function accessLevel(fact: VisibilityFact, actor: string): "VISIBLE" | "GRANTED" | "HIDDEN" {
  if (fact.visible_to.includes(actor)) return "VISIBLE";
  if (fact.granted_to?.includes(actor)) return "GRANTED";
  return "HIDDEN";
}

export function VisibilityExplorer() {
  const [selectedActor, setSelectedActor] = useState<string>("public");
  const actorInfo = ACTOR_LABELS[selectedActor] ?? {
    title: selectedActor,
    roleTag: "ACTOR",
    summary: "",
  };

  const visibleCount = VISIBILITY_DATA.facts.filter((f) => accessLevel(f, selectedActor) === "VISIBLE").length;
  const grantedCount = VISIBILITY_DATA.facts.filter((f) => accessLevel(f, selectedActor) === "GRANTED").length;
  const hiddenCount = VISIBILITY_DATA.facts.length - visibleCount - grantedCount;

  return (
    <div className="panel-inner">
      {/* Interactive Role Switcher & Enclave Trust Boundary */}
      <section className="ledger-card" aria-labelledby="vis-heading">
        <div className="ledger-card-header">
          <div>
            <h2 id="vis-heading" className="ledger-card-title">
              Selective Visibility &amp; Trust Boundary
            </h2>
            <p className="ledger-card-subtitle">
              Loaded directly from <span className="mono">visibility.json</span> (synchronized cell-for-cell with{" "}
              <span className="mono">THREAT-MODEL.md</span> §1). Switch roles to inspect exactly what each party can
              observe.
            </p>
          </div>
          <span className="stamp stamp-neutral">{VISIBILITY_DATA.facts.length} PAYROLL FACTS</span>
        </div>

        <div className="control-bar" role="group" aria-label="Select actor perspective">
          {VISIBILITY_DATA.actors.map((actor) => {
            const isSelected = selectedActor === actor;
            const isEnclave = actor === "Hinkal enclave";
            const cls = isSelected
              ? isEnclave
                ? "btn btn-danger-active"
                : "btn btn-active"
              : "btn";
            return (
              <button
                key={actor}
                type="button"
                className={cls}
                aria-pressed={isSelected}
                data-testid={`actor-${actor.toLowerCase().replace(/\s+/g, "-")}`}
                onClick={() => setSelectedActor(actor)}
              >
                {ACTOR_LABELS[actor]?.title ?? actor}
              </button>
            );
          })}
        </div>

        <div
          className={`notice ${selectedActor === "Hinkal enclave" ? "notice-fail" : ""}`}
          style={{ marginBlockStart: "0.9rem" }}
          data-testid="actor-summary"
        >
          <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: "0.5rem" }}>
            <strong>
              {actorInfo.title} ({actorInfo.roleTag})
            </strong>
            <span className="mono" style={{ fontSize: "0.8rem" }}>
              Directly Visible: {visibleCount} · Selectively Granted: {grantedCount} · Hidden: {hiddenCount}
            </span>
          </div>
          <p style={{ margin: "0.45rem 0 0" }}>{actorInfo.summary}</p>
        </div>

        {/* Candid Permanent Disclosure on Hinkal Enclave */}
        <div className="notice notice-warn" style={{ marginBlockStart: "0.85rem" }}>
          <strong>Honest Trust Boundary — Hinkal Enclave Decryption:</strong> Local proving (
          <span className="mono">generateProofRemotely: false</span>) keeps the payer&apos;s viewing key and spending
          key off Hinkal servers, and the Veilroll auditor issues zero calls to Hinkal. However, Hinkal&apos;s SDK
          seals every encrypted output note to <span className="mono">ENCLAVE_PUBKEY</span> in addition to the
          recipient&apos;s key — privacy is enforced toward the public and peer contractors, not toward Hinkal&apos;s
          enclave operator.
        </div>

        {/* Role-Filtered & Full Visibility Matrix */}
        <div
          tabIndex={0}
          role="region"
          aria-labelledby="visibility-matrix-caption"
          className="table-wrapper"
          style={{ marginBlockStart: "1rem" }}
          data-testid="visibility-matrix"
        >
          <table className="data-table">
            <caption id="visibility-matrix-caption">
              Selective Visibility Matrix — Spotlight: {actorInfo.title}
            </caption>
            <thead>
              <tr>
                <th scope="col">Payroll Fact</th>
                <th scope="col">{actorInfo.title}</th>
                <th scope="col">Visible To</th>
                <th scope="col">Selectively Granted To</th>
                <th scope="col">Cryptographic / Protocol Mechanism</th>
              </tr>
            </thead>
            <tbody>
              {VISIBILITY_DATA.facts.map((item) => {
                const level = accessLevel(item, selectedActor);
                const rowCls =
                  selectedActor === "Hinkal enclave" && level === "VISIBLE"
                    ? "row-fail"
                    : level === "VISIBLE" && selectedActor === "public"
                      ? "row-warn"
                      : undefined;
                return (
                  <tr key={item.fact} className={rowCls}>
                    <th scope="row">{item.fact}</th>
                    <td data-label={actorInfo.title}>
                      <span
                        className={`stamp ${
                          level === "HIDDEN"
                            ? "stamp-pass"
                            : level === "GRANTED"
                              ? "stamp-neutral"
                              : selectedActor === "Hinkal enclave" || selectedActor === "public"
                                ? "stamp-fail"
                                : "stamp-warn"
                        }`}
                      >
                        {level}
                      </span>
                    </td>
                    <td data-label="Visible To" className="mono" style={{ fontSize: "0.78rem" }}>
                      {item.visible_to.join(", ")}
                    </td>
                    <td data-label="Selectively Granted To" className="mono" style={{ fontSize: "0.78rem" }}>
                      {item.granted_to && item.granted_to.length > 0 ? item.granted_to.join(", ") : "—"}
                    </td>
                    <td data-label="Mechanism">{item.how}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Empirical BSC Mainnet Exposure Data */}
      <section className="ledger-card" aria-labelledby="exposure-heading">
        <div className="ledger-card-header">
          <div>
            <h3 id="exposure-heading" className="ledger-card-title">
              Empirical BSC Mainnet Payroll Exposure (2.5-Hour On-Chain Slice)
            </h3>
            <p className="ledger-card-subtitle">
              Measured directly from public BSC mainnet USDT <span className="mono">Transfer</span> logs across blocks{" "}
              <span className="mono">{MAINNET_EXPOSURE_SLICE.blockRange}</span> ({MAINNET_EXPOSURE_SLICE.windowLabel};{" "}
              {MAINNET_EXPOSURE_SLICE.totalUsdtTransfers.toLocaleString()} total transfers).
            </p>
          </div>
          <span className="stamp stamp-fail">100% PUBLICLY EXPOSED</span>
        </div>

        <div className="metric-grid">
          <div className="metric-box">
            <span className="metric-label">1-to-Many Batch Payouts</span>
            <span className="metric-value">{MAINNET_EXPOSURE_SLICE.batchTransactions.toLocaleString()}</span>
            <span className="metric-note">
              {MAINNET_EXPOSURE_SLICE.batchSenders.toLocaleString()} payers &rarr;{" "}
              {MAINNET_EXPOSURE_SLICE.batchRecipients.toLocaleString()} recipients
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Payroll-Like Batches</span>
            <span className="metric-value">{MAINNET_EXPOSURE_SLICE.payrollLikeBatches}</span>
            <span className="metric-note">
              {MAINNET_EXPOSURE_SLICE.payrollLikePayers} distinct payers,{" "}
              {MAINNET_EXPOSURE_SLICE.payrollLikeLegs.toLocaleString()} transfer legs
            </span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Exposed Payees</span>
            <span className="metric-value">{MAINNET_EXPOSURE_SLICE.payrollLikeRecipients.toLocaleString()}</span>
            <span className="metric-note">Every wallet, amount &amp; employer link readable on-chain</span>
          </div>
          <div className="metric-box">
            <span className="metric-label">Median / P90 Payout</span>
            <span className="metric-value">
              {MAINNET_EXPOSURE_SLICE.medianUsdt} / {MAINNET_EXPOSURE_SLICE.p90Usdt.toLocaleString()} USDT
            </span>
            <span className="metric-note">100% of compensation amounts visible to competitors</span>
          </div>
        </div>

        <p style={{ margin: "0.85rem 0 0", fontSize: "0.82rem", color: "var(--ink-secondary)" }}>
          {MAINNET_EXPOSURE_SLICE.heuristicNote} Full methodology and reproduction scripts are documented in{" "}
          <span className="mono">THREAT-MODEL.md</span> §5. Note also what remains public in Veilroll: the shallow BSC
          Hinkal pool (~1,363 total commitments as of block 140,237,525; ~9.5 leaves/day over the 1,337-leaf baseline) means public
          withdrawals and shielding deposits can still be correlated by timing or relayer fee hints; private-to-private transfers
          and fresh single-period wallets reduce that linkage surface.
        </p>
      </section>
    </div>
  );
}
