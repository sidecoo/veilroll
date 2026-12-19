import { useMemo, useState } from "react";
import {
  formatExactWeiDecimal,
  parseAmount,
  parsePaymentProofJson,
  verifyPaymentProof,
  type PaymentProofBundle,
} from "@veilroll/core/src/index.js";
import { MAINNET_L001_PAYMENT_PROOF_V1, MAINNET_L001_PAYMENT_PROOF_V2_DEMO } from "../data/mainnetProofBundle";

type SlipPreset = "mainnet_v1" | "padded_v2" | "custom";
type SlipTamper = "none" | "tamper_amount" | "tamper_payee" | "tamper_sig";

function shortHex(h: string, head = 12, tail = 8): string {
  if (h.length <= head + tail + 2) return h;
  return `${h.slice(0, head)}…${h.slice(-tail)}`;
}

const MAINNET_PAYER_2026_12_18 = "0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8";

export function ContractorProofPage() {
  const [preset, setPreset] = useState<SlipPreset>("mainnet_v1");
  const [tamper, setTamper] = useState<SlipTamper>("none");
  const [expectedEmployer, setExpectedEmployer] = useState(MAINNET_PAYER_2026_12_18);
  const [thresholdUsdt, setThresholdUsdt] = useState("0.50");
  const [customJson, setCustomJson] = useState("");
  const [customErr, setCustomErr] = useState<string | null>(null);

  const activeSlip: PaymentProofBundle | null = useMemo(() => {
    let base: PaymentProofBundle | null = null;
    if (preset === "mainnet_v1") {
      base = structuredClone(MAINNET_L001_PAYMENT_PROOF_V1);
    } else if (preset === "padded_v2") {
      base = structuredClone(MAINNET_L001_PAYMENT_PROOF_V2_DEMO);
    } else if (customJson.trim()) {
      try {
        base = parsePaymentProofJson(customJson);
        setCustomErr(null);
      } catch (e) {
        setCustomErr((e as Error).message);
        return null;
      }
    }
    if (!base) return null;
    if (tamper === "tamper_amount") {
      base.line.amountWei = (BigInt(base.line.amountWei) + 100000000000000000n).toString();
    } else if (tamper === "tamper_payee") {
      base.line.payee = `${base.line.payee} (FORGED)`;
    } else if (tamper === "tamper_sig") {
      base.slipSignature = base.slipSignature.slice(0, -2) + (base.slipSignature.endsWith("ff") ? "00" : "ff");
    }
    return base;
  }, [preset, tamper, customJson]);

  const thresholdWei = useMemo(() => {
    try {
      const t = thresholdUsdt.trim();
      if (!t || t === "0") return undefined;
      return parseAmount(t, 18);
    } catch {
      return undefined;
    }
  }, [thresholdUsdt]);

  const verification = useMemo(() => {
    if (!activeSlip) return null;
    const trimmedExpected = expectedEmployer.trim();
    return verifyPaymentProof(activeSlip, {
      expectedPayerAddress: trimmedExpected.length > 0 ? trimmedExpected : undefined,
      minThresholdWei: thresholdWei,
    });
  }, [activeSlip, expectedEmployer, thresholdWei]);

  return (
    <div className="panel-inner">
      <section className="ledger-card" aria-labelledby="contractor-heading">
        <div className="ledger-card-header">
          <div>
            <h2 id="contractor-heading" className="ledger-card-title">
              Contractor Proof of Payment (Selective Income Disclosure)
            </h2>
            <p className="ledger-card-subtitle">
              Allows a contractor paid privately on BSC mainnet to prove their individual income to a bank, landlord, or tax
              authority offline — without exposing colleagues&apos; pay, company totals, or other payroll lines.
            </p>
          </div>
          <span className="stamp stamp-pass">PRIVATE→PRIVATE PROOF ONLY</span>
        </div>

        <div className="control-bar" role="group" aria-label="Payment proof preset selector">
          <button
            type="button"
            className={preset === "mainnet_v1" ? "btn btn-active" : "btn"}
            aria-pressed={preset === "mainnet_v1"}
            data-testid="slip-preset-v1"
            onClick={() => {
              setPreset("mainnet_v1");
              setTamper("none");
            }}
          >
            Real BSC Mainnet L001 (v1 · 0xad37…ce3d)
          </button>
          <button
            type="button"
            className={preset === "padded_v2" ? "btn btn-active" : "btn"}
            aria-pressed={preset === "padded_v2"}
            data-testid="slip-preset-v2"
            onClick={() => {
              setPreset("padded_v2");
              setTamper("none");
            }}
          >
            Zero-Headcount-Leakage (v2 Padded 2⁸ Tree)
          </button>
          <button
            type="button"
            className={preset === "custom" ? "btn btn-active" : "btn"}
            aria-pressed={preset === "custom"}
            onClick={() => {
              setPreset("custom");
              setTamper("none");
              setExpectedEmployer("");
            }}
          >
            Import Custom Slip JSON
          </button>
        </div>

        {preset !== "custom" && (
          <div className="control-bar" style={{ marginBlockStart: "0.75rem" }} role="group" aria-label="Slip tamper checks">
            <span className="metric-label" style={{ marginInlineEnd: "0.35rem" }}>
              Tamper Test:
            </span>
            {(
              [
                ["none", "Authentic Slip"],
                ["tamper_amount", "Forge Amount (+0.10 USDT)"],
                ["tamper_payee", "Forge Payee Name"],
                ["tamper_sig", "Forge Employer Signature"],
              ] as [SlipTamper, string][]
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={tamper === id ? (id === "none" ? "btn btn-active" : "btn btn-danger-active") : "btn btn-subtle"}
                data-testid={`slip-tamper-${id}`}
                onClick={() => setTamper(id)}
              >
                {label}
              </button>
            ))}
          </div>
        )}

        {preset === "custom" && (
          <div className="field" style={{ marginBlockStart: "0.9rem" }}>
            <label htmlFor="custom-slip-json">Paste veilroll/v1/payment-proof or veilroll/v2/payment-proof JSON</label>
            <textarea
              id="custom-slip-json"
              placeholder='{"schema":"veilroll/v2/payment-proof", ...}'
              value={customJson}
              onChange={(e) => setCustomJson(e.target.value)}
            />
            {customErr && (
              <div className="notice notice-fail" role="alert">
                <strong>Invalid Slip JSON:</strong> {customErr}
              </div>
            )}
          </div>
        )}

        <div className="form-grid" style={{ marginBlockStart: "1rem" }}>
          <div className="field">
            <label htmlFor="expected-employer">Expected Employer Single-Period Address (Recommended)</label>
            <span className="field-hint">
              On-chain receipt proves payment to stealth address; bind an expected employer address to verify WHO signed the slip.
            </span>
            <input
              id="expected-employer"
              type="text"
              className="mono"
              placeholder="0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8"
              value={expectedEmployer}
              onChange={(e) => setExpectedEmployer(e.target.value)}
            />
            <div className="control-bar" style={{ marginBlockStart: "0.35rem" }}>
              <button
                type="button"
                className="btn btn-subtle"
                onClick={() => setExpectedEmployer(MAINNET_PAYER_2026_12_18)}
              >
                Bind 2026-12-18 Mainnet Payer
              </button>
              <button type="button" className="btn btn-subtle" onClick={() => setExpectedEmployer("")}>
                Clear (Unbound Mode)
              </button>
            </div>
          </div>
          <div className="field">
            <label htmlFor="income-threshold">Third-Party Income Threshold Check (USDT)</label>
            <span className="field-hint">Verify &quot;income ≥ X&quot; locally without revealing colleagues or total payroll</span>
            <input
              id="income-threshold"
              type="text"
              inputMode="decimal"
              value={thresholdUsdt}
              onChange={(e) => setThresholdUsdt(e.target.value)}
            />
          </div>
        </div>
      </section>

      {verification && activeSlip && (
        <section className="ledger-card" aria-labelledby="slip-result-heading">
          <div className="ledger-card-header">
            <div>
              <h3 id="slip-result-heading" className="ledger-card-title">
                Offline Proof-of-Payment Verdict — <span className="mono">{verification.lineId}</span>
              </h3>
              <p className="ledger-card-subtitle">
                Schema <span className="mono">{verification.schema}</span> · Payee <strong>{verification.payee}</strong>
              </p>
            </div>
            <span
              className={`stamp ${
                !verification.ok ? "stamp-fail" : verification.payerBindingChecked ? "stamp-pass" : "stamp-warn"
              }`}
              data-testid="slip-verdict"
            >
              {!verification.ok
                ? "PROOF FAILED"
                : verification.payerBindingChecked
                  ? "VERIFIED ON-CHAIN PRIVATE PAYMENT (EMPLOYER BOUND)"
                  : "PAYMENT VERIFIED · EMPLOYER IDENTITY UNCHECKED"}
            </span>
          </div>

          {verification.ok && !verification.payerBindingChecked && (
            <div className="notice notice-warn" style={{ marginBlockEnd: "0.9rem" }} data-testid="employer-unchecked-warning">
              <strong>Employer Identity Unchecked:</strong> On-chain Poseidon4 confirms a private transfer paid this stealth
              address, but <em>any</em> key can self-sign a slip unless you enter the employer&apos;s known EVM address in the
              &quot;Expected Employer&quot; field above.
            </div>
          )}

          <div className="metric-grid">
            <div className="metric-box">
              <span className="metric-label">Employer Signature (EIP-191)</span>
              <span className="metric-value" style={{ color: verification.slipSignatureOk ? "var(--pass)" : "var(--fail)" }}>
                {verification.slipSignatureOk ? "VALID" : "INVALID"}
              </span>
              <span className="metric-note mono">
                {verification.payerSigner ? shortHex(verification.payerSigner, 10, 6) : "Unrecovered"}
              </span>
            </div>
            <div className="metric-box">
              <span className="metric-label">Merkle Inclusion Proof</span>
              <span className="metric-value" style={{ color: verification.merkleProofOk ? "var(--pass)" : "var(--fail)" }}>
                {verification.merkleProofOk ? "VALID" : "FAILED"}
              </span>
              <span className="metric-note">
                Depth {activeSlip.proof.length} ·{" "}
                {verification.leaksHeadcountLowerBound ? "v1 (leaks headcount lower bound)" : "v2 padded 256-slot (hides headcount)"}
              </span>
            </div>
            <div className="metric-box">
              <span className="metric-label">Raw BSC Receipt Poseidon4</span>
              <span className="metric-value" style={{ color: verification.onChainPaymentOk ? "var(--pass)" : "var(--fail)" }}>
                {verification.onChainPaymentOk ? "1/1 MATCH" : "MISMATCH"}
              </span>
              <span className="metric-note">Matched against on-chain NewCommitment log</span>
            </div>
            <div className="metric-box">
              <span className="metric-label">Verified Income Amount</span>
              <span className="metric-value">{formatExactWeiDecimal(verification.amountWei, 18)} USDT</span>
              <span className="metric-note">
                {verification.thresholdCheck
                  ? verification.thresholdCheck.meetsThreshold
                    ? `MEETS >= ${formatExactWeiDecimal(verification.thresholdCheck.thresholdWei, 18)} USDT`
                    : `BELOW ${formatExactWeiDecimal(verification.thresholdCheck.thresholdWei, 18)} USDT`
                  : "Enter threshold above"}
              </span>
            </div>
          </div>

          {verification.problems.length > 0 && (
            <div className="notice notice-fail" style={{ marginBlockStart: "1rem" }} role="alert">
              <strong>Verification Failures:</strong>
              <ul style={{ margin: "0.4rem 0 0", paddingInlineStart: "1.2rem" }}>
                {verification.problems.map((p, i) => (
                  <li key={i} className="mono" style={{ fontSize: "0.8rem" }}>
                    {p}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {verification.poseidonCheck && (
            <div className={`tri-check-box ${verification.poseidonCheck.matched ? "" : "tri-fail"}`} style={{ marginBlockStart: "1rem" }}>
              <div className="tri-row">
                <span className="tri-label">BSC Mainnet Tx &amp; Block Anchor</span>
                <span>
                  {verification.anchor ? (
                    <a href={verification.anchor.bscScanTxUrl} target="_blank" rel="noopener noreferrer">
                      {shortHex(verification.anchor.txHash, 14, 10)} (Block {verification.anchor.blockNumber.toLocaleString()}) ↗
                    </a>
                  ) : (
                    "—"
                  )}
                </span>
              </div>
              <div className="tri-row">
                <span className="tri-label">Receipt NewCommitment Log</span>
                <span>{shortHex(verification.poseidonCheck.receiptCommitment, 18, 10)}</span>
              </div>
              <div className="tri-row">
                <span className="tri-label">Browser Poseidon4 Recompute</span>
                <span>{shortHex(verification.poseidonCheck.recomputedCommitment, 18, 10)}</span>
              </div>
              <div className="tri-row">
                <span className="tri-label">Recipient Stealth Address / Timestamp</span>
                <span>
                  {shortHex(verification.poseidonCheck.stealthAddress, 14, 8)} @ ts={verification.poseidonCheck.timeStamp}
                </span>
              </div>
            </div>
          )}

          <div className="notice notice-warn" style={{ marginBlockStart: "1rem" }}>
            <strong>Selective Disclosure Trade-Offs (Candid Scope):</strong>
            <ul style={{ margin: "0.4rem 0 0", paddingInlineStart: "1.2rem" }}>
              {verification.privacyDisclosures.map((d, i) => (
                <li key={i}>{d}</li>
              ))}
            </ul>
          </div>
        </section>
      )}
    </div>
  );
}
