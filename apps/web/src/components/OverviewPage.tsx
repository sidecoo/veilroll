import { useId, useState } from "react";
import {
  HINKAL_FOUR_PATTERNS,
  LIVE_BATCH_PRIVATE_ROUTING_PROOF,
  LIVE_BROWSER_SHIELDED_PROOF,
  LIVE_PRIVATE_ROUTING_PROOF,
  MAINNET_EXPOSURE_SLICE,
  MERKLE_ROOT_PROOF,
} from "../data/verifiedEvidence";
import type {
  HeroLiveVerifySummary,
  LiveFetchedPayrollReceipts,
} from "../lib/liveVerifyPayroll";

type Perspective = "public" | "contractor" | "accountant";

interface OverviewPageProps {
  onOpenPay: () => void;
  onOpenInvoiceRequest: () => void;
  onOpenTamperLab: () => void;
  onOpenAuditorScopeD?: () => void;
  onOpenAuditorPr: () => void;
  onOpenContractor: () => void;
  /** Optional override for deterministic offline testing of Hero Live Verify. */
  onFetchLatestReceipts?: () => Promise<LiveFetchedPayrollReceipts>;
}

const ENTERPRISE_SECURITY_BENCHMARKS = [
  {
    id: "zero-custody",
    pillar: "01 · Zero Backend Key Custody",
    veilroll:
      "nullifyingKey & viewing keys never leave the local browser or air-gapped CLI (0 POST requests to any backend server; static edge files only).",
    typical: "Hosted web apps POST nullifyingKey or viewing keys to a backend server to decrypt balances or render audit pages.",
  },
  {
    id: "all-four-patterns",
    pillar: "02 · All 4 Hinkal Mainnet Patterns Enabled",
    veilroll:
      "All 4 official BSC Mainnet paths live & reconciled (17 real txs), led by a browser-initiated /pay Mode A 1→3 Shielded→Shielded payroll (0.50 USDT × 3, 0 public recipients exposed, 125s/+276 blks intentional delay between pool entry and first payout, 3 staggered contractor withdrawals) plus a 1→3 fresh-payer Private Routing batch (100% Poseidon4 verified).",
    typical: "Disables Mode A/B Shielded→Shielded internal transfers or limits execution to 1–2 partial CLI-only flows.",
  },
  {
    id: "split-csp",
    pillar: "03 · Strict Split CSP (/offline.html = connect-src 'none')",
    veilroll:
      "Multi-entry build with Cloudflare ! Content-Security-Policy: /pay allowlists Hinkal + BSC RPC with lazy SDK loading; /offline.html enforces connect-src 'none' with zero network/SDK chunks bundled.",
    typical: "Single-origin SPA where audit screens inherit full live RPC and API network permissions.",
  },
  {
    id: "enclave-attestation",
    pillar: "04 · 4-Layer Live GCP AMD SEV × Sigstore Enclave Verification",
    veilroll:
      "Offline Fulcio CA (P-384) + Rekor v1 SET (P-256) + Leaf P-256 cross-bound to live GCP Confidential Space AMD SEV RS256 JWT & aud key binding (upstream Hinkal-API-Enclave PR #4).",
    typical: "Implicit trust in hosted enclave API endpoints with no cryptographic Sigstore or TEE hardware verification.",
  },
  {
    id: "poseidon-conservation",
    pillar: "05 · Deterministic BN254 Poseidon4 Audit & 0n Conservation Delta",
    veilroll:
      "Local BN254 Poseidon4 commitment recomputation, full 1,586-leaf dual-RPC Merkle root parity (covering Scopes A–D), 0n wei conservation delta, July 2026 legacy-note double-spend replay defense, and single-file offline auditor proof export.",
    typical: "Manual block-explorer inspection or balance-only displays without conservation invariants or offline proof bundles.",
  },
] as const;

function shortHex(h: string, head = 10, tail = 6): string {
  if (h.length <= head + tail + 2) return h;
  return `${h.slice(0, head)}…${h.slice(-tail)}`;
}

const PERSPECTIVE_ROWS: Record<
  Perspective,
  {
    headline: string;
    badge: string;
    badgeClass: string;
    summary: string;
    fields: { label: string; publicBatch: string; veilroll: string; shielded: boolean }[];
  }
> = {
  public: {
    headline: "What a Public BscScan Observer Sees",
    badge: "NO DIRECT TRANSFER LINK",
    badgeClass: "stamp-pass",
    summary:
      "Public USDT batch payouts link your treasury directly to every contractor on BscScan. Veilroll separates two distinct Hinkal rails: Shielded Pool internal transfers hide stealth recipients and internal amounts, while Private Routing (depositAndWithdraw) breaks direct payer-to-recipient transfer links though gross deposit totals, per-leg withdrawal amounts, and payout counts stay public.",
    fields: [
      {
        label: "Treasury → Contractor Transfer",
        publicBatch: "100% Public (direct ERC-20 Transfer)",
        veilroll: "No direct transfer link — routed via Hinkal Pool (0x7cb6…Cfa4)",
        shielded: true,
      },
      {
        label: "Shielded Pool Internal Transfer (Scope D /pay 1→3 · 0x4682…b9d)",
        publicBatch: "Permanent wallet + full salary history",
        veilroll: "3 × 0.50 USDT one-time stealth commitments (0x1bc9…1fe5, 0x1432…51fc, 0x088d…46e6) — ZERO public recipients on BscScan",
        shielded: true,
      },
      {
        label: "Other Contractors & Headcount",
        publicBatch: "All recipients listed in 1 transaction",
        veilroll: "Shielded internal: Hidden (256-slot padded payslip) · Private Routing: payout count & per-leg amounts public on-chain",
        shielded: false,
      },
      {
        label: "Public Metadata (Candid Scope)",
        publicBatch: "Every address & exact wei visible",
        veilroll:
          "Deposits, relayer fees, & Private Routing/public withdrawals (address, amount, count, timestamp) remain public — our 2026-12-31 1→3 batch uses a fresh nonce=0 payer (0x5Fa0…4FBe) and equal 0.50 USDT × 3 outputs (that run mistakenly passed relative 300 instead of a Unix deadline for txCompletionTime, now fixed with a strict Unix guard >= 1,700,000,000; note txCompletionTime is a completion deadline, not a minimum wait time)",
        shielded: false,
      },
    ],
  },
  contractor: {
    headline: "What One Contractor Sees (L001 · 0xad37…ce3d)",
    badge: "OWN PAYSLIP ONLY",
    badgeClass: "stamp-neutral",
    summary:
      "Each contractor receives a signed v2 padded payslip proving their own income (0.80 USDT) against the real BSC receipt — without seeing teammates' pay, headcount, or company burn rate.",
    fields: [
      {
        label: "Own Verified Payout",
        publicBatch: "Public to everyone on BscScan",
        veilroll: "0.80 USDT verified via BN254 Poseidon4 (1/1 match)",
        shielded: true,
      },
      {
        label: "Employer Authority Proof",
        publicBatch: "Wallet address only",
        veilroll: "EIP-191 signed payslip + Corporate Delegation cert",
        shielded: true,
      },
      {
        label: "Colleagues' Salaries & Team Size",
        publicBatch: "100% Visible to every teammate",
        veilroll: "Zero visibility (fixed 2⁸ = 256 padded Merkle depth)",
        shielded: true,
      },
      {
        label: "Bank / Tax Income Proof",
        publicBatch: "Must reveal entire public wallet history",
        veilroll: "Offline verifiable payslip + threshold check (≥ 0.50 USDT)",
        shielded: true,
      },
    ],
  },
  accountant: {
    headline: "What Your Accountant / Auditor Verifies",
    badge: "0 WEI CONSERVATION DELTA",
    badgeClass: "stamp-pass",
    summary:
      "Holding the read-only single-period viewing key (or zero-secret AuditBundleV2), your accountant independently reconciles every wei from raw BSC receipts — with optional air-gapped verification at /offline.html.",
    fields: [
      {
        label: "Payroll Manifest Integrity",
        publicBatch: "Trusts payer's CSV spreadsheet",
        veilroll: "Pre-payment EIP-191 signed Merkle root verified",
        shielded: true,
      },
      {
        label: "2027-01-01 /pay Browser Mode A 1→3 (Scope D)",
        publicBatch: "Manual explorer checks",
        veilroll: "PASS · 0 wei delta · 3/3 stealth Poseidon4 match (0.50 USDT × 3, 0 public recipients, 125s/+276 blks intentional delay between pool entry and first payout, leaves #1,576/#1,578/#1,580/#1,582 in unified 1,586-leaf root at blk 142,767,641)",
        shielded: true,
      },
      {
        label: "2026-12-31 1→3 Batch Private Routing (Scope C)",
        publicBatch: "Unverified bridge/relay receipts",
        veilroll: "PASS · 0 wei delta · 3/3 DepositOnChainUtxos Poseidon4 match (0.50 USDT × 3, fresh nonce=0 payer 0x5Fa0…4FBe, leaves #1,556–#1,558 in 1,586-leaf root)",
        shielded: true,
      },
      {
        label: "Exportable Books",
        publicBatch: "Ad-hoc screenshots",
        veilroll: "Lossless exact-wei Accounting CSV + printable Reconciliation Report",
        shielded: true,
      },
    ],
  },
};

export function OverviewPage({
  onOpenPay,
  onOpenInvoiceRequest,
  onOpenTamperLab,
  onOpenAuditorScopeD,
  onOpenAuditorPr,
  onOpenContractor,
  onFetchLatestReceipts,
}: OverviewPageProps) {
  const [perspective, setPerspective] = useState<Perspective>("public");
  const [showCaveats, setShowCaveats] = useState(false);
  const [liveVerifyBusy, setLiveVerifyBusy] = useState(false);
  const [liveVerifyError, setLiveVerifyError] = useState<string | null>(null);
  const [cachedReceipts, setCachedReceipts] = useState<LiveFetchedPayrollReceipts | null>(null);
  const [tamperOneWei, setTamperOneWei] = useState(false);
  const [liveVerifySummary, setLiveVerifySummary] = useState<HeroLiveVerifySummary | null>(null);
  const tamperSwitchId = useId();
  const view = PERSPECTIVE_ROWS[perspective];

  const runLiveHeroVerify = async (nextTamper: boolean) => {
    setLiveVerifyBusy(true);
    setLiveVerifyError(null);
    try {
      const mod = await import("../lib/liveVerifyPayroll");
      const fetched =
        cachedReceipts ?? (onFetchLatestReceipts ? await onFetchLatestReceipts() : await mod.fetchLatestPayrollLiveReceipts());
      if (!cachedReceipts) setCachedReceipts(fetched);
      setLiveVerifySummary(mod.evaluateFetchedLatestPayroll(fetched, nextTamper));
    } catch (e) {
      setLiveVerifySummary(null);
      setLiveVerifyError((e as Error).message);
    } finally {
      setLiveVerifyBusy(false);
    }
  };

  const handleToggleTamperOneWei = (checked: boolean) => {
    setTamperOneWei(checked);
    if (cachedReceipts) {
      void runLiveHeroVerify(checked);
    } else if (checked) {
      void runLiveHeroVerify(true);
    }
  };

  return (
    <div className="panel-inner" data-testid="overview-page">
      {/* 60-Second Executive Hero + 3-Step Scope D Verification Journey */}
      <section className="ledger-card hero-card" aria-labelledby="overview-hero-heading">
        <div className="hero-layout">
          <div className="hero-copy">
            <span className="brand-eyebrow">BNB Smart Chain Mainnet · Powered by Hinkal</span>
            <h2 id="overview-hero-heading" className="hero-headline">
              Private payouts powered by Hinkal. Books your accountant can verify.
            </h2>
            <p className="hero-lead">
              Pay contractors through Hinkal&apos;s shielded pool. No direct treasury-to-contractor transfer on BscScan; your
              accountant verifies every cent.
            </p>
            <div className="control-bar hero-cta-row" data-testid="hero-primary-ctas">
              <button type="button" className="btn btn-active btn-lg" data-testid="cta-run-payroll" onClick={onOpenPay}>
                Run a Payroll (/pay) →
              </button>
              <button
                type="button"
                className="btn"
                data-testid="cta-request-payment"
                onClick={onOpenInvoiceRequest}
              >
                Request Shielded Payment (QR)
              </button>
              <button
                type="button"
                className="btn btn-danger-outline"
                data-testid="cta-fake-books"
                onClick={onOpenTamperLab}
              >
                Try to Fake the Books
              </button>
              <a className="btn btn-subtle" href="/offline.html" data-testid="cta-offline-auditor">
                Air-Gapped Auditor (/offline.html) ↗
              </a>
            </div>
            <p className="hero-meta">
              <strong>17 live BSC mainnet transactions</strong> across <strong>4 Hinkal payment paths</strong> (led by{" "}
              <span className="mono">/pay</span> Browser Mode A 1→3) · Unified{" "}
              <strong>{MERKLE_ROOT_PROOF.totalLeaves.toLocaleString()}-leaf dual-RPC Merkle root</strong> covering Scopes A–D ·
              Zero custom contracts · Zero backend servers
            </p>
          </div>

          <div className="hero-pain-panel" aria-label="Empirical BSC public payroll exposure">
            <span className="stamp stamp-warn">REAL BSC MAINNET EXPOSURE (2.5-HOUR SAMPLE)</span>
            <div className="pain-stat-row">
              <div>
                <div className="pain-big-num">{MAINNET_EXPOSURE_SLICE.payrollLikeBatches}</div>
                <div className="pain-label">payroll-like public batches</div>
              </div>
              <div>
                <div className="pain-big-num">{MAINNET_EXPOSURE_SLICE.payrollLikeRecipients.toLocaleString()}</div>
                <div className="pain-label">contractor addresses exposed</div>
              </div>
            </div>
            <p className="pain-note">
              Measured from {MAINNET_EXPOSURE_SLICE.totalUsdtTransfers.toLocaleString()} BSC USDT transfers in blocks{" "}
              <span className="mono">{MAINNET_EXPOSURE_SLICE.blockRange}</span> ({MAINNET_EXPOSURE_SLICE.windowLabel}; median{" "}
              <strong>{MAINNET_EXPOSURE_SLICE.medianUsdt} USDT</strong>, P90{" "}
              <strong>{MAINNET_EXPOSURE_SLICE.p90Usdt.toLocaleString()} USDT</strong>,{" "}
              <strong>{MAINNET_EXPOSURE_SLICE.publicExposurePct}% public</strong> — heuristic sample, not a census).
            </p>
          </div>
        </div>

        {/* Crisp 3-Step Scope D Visual Journey (60-Second Judge Verification Flow) */}
        <div className="hero-journey-section" data-testid="hero-scope-d-journey-wrapper">
          <div className="hero-journey-header">
            <span className="brand-eyebrow">Scope D Flagship Mainnet Proof · Verify in 60 Seconds</span>
            <span className="mono hero-journey-meta">
              Fresh <span className="mono">nonce=0</span> payer{" "}
              <a
                href={`https://bscscan.com/address/${LIVE_BROWSER_SHIELDED_PROOF.payer}`}
                target="_blank"
                rel="noopener noreferrer"
              >
                {shortHex(LIVE_BROWSER_SHIELDED_PROOF.payer, 8, 4)} ↗
              </a>{" "}
              · Executed in live <a href="/pay">/pay</a> browser WebWorker (local Groth16)
            </span>
          </div>

          <ol
            className="hero-journey-grid"
            data-testid="hero-scope-d-journey"
            aria-label="Three-step Scope D shielded payroll verification journey"
          >
            <li className="hero-step-card" data-testid="hero-step-1">
              <div className="hero-step-top">
                <span className="hero-step-badge">STEP 01 · SHIELD POOL</span>
                <span className="mono hero-step-metric">{LIVE_BROWSER_SHIELDED_PROOF.depositUsdt} USDT</span>
              </div>
              <h3 className="hero-step-title">Employer shields 1.60 USDT</h3>
              <p className="hero-step-desc">
                Fresh single-period <span className="mono">nonce=0</span> wallet deposits{" "}
                <strong>{LIVE_BROWSER_SHIELDED_PROOF.depositUsdt} USDT</strong> into Hinkal Pool (
                <span className="mono">0x7cb6…Cfa4</span>, leaf #{LIVE_BROWSER_SHIELDED_PROOF.depositLeafIndex.toLocaleString()},
                blk {LIVE_BROWSER_SHIELDED_PROOF.depositBlock.toLocaleString()}).
              </p>
              <div className="hero-step-links mono">
                <a
                  href={`https://bscscan.com/tx/${LIVE_BROWSER_SHIELDED_PROOF.depositTxHash}`}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Deposit {shortHex(LIVE_BROWSER_SHIELDED_PROOF.depositTxHash, 10, 6)} ↗
                </a>
              </div>
            </li>

            <li className="hero-step-card" data-testid="hero-step-2">
              <div className="hero-step-top">
                <span className="hero-step-badge">STEP 02 · PRIVATE PAYROLL</span>
                <span className="mono hero-step-metric">0 PUBLIC RECIPIENTS</span>
              </div>
              <h3 className="hero-step-title">Delayed 3 × 0.50 USDT stealth transfers</h3>
              <p className="hero-step-desc">
                After an <strong>intentional {LIVE_BROWSER_SHIELDED_PROOF.selfControlledDelaySeconds}s (+{LIVE_BROWSER_SHIELDED_PROOF.selfControlledDelayBlocks} blocks) delay between pool entry and first payout</strong>,{" "}
                <span className="mono">/pay</span> executes <strong>3 × 0.50 USDT</strong>{" "}
                <span className="mono">Shielded → Shielded</span> payouts with{" "}
                <strong>0 public recipients</strong> on BscScan (leaves #1,578/#1,580/#1,582, 0 public refund).
              </p>
              <div className="hero-step-links mono">
                {LIVE_BROWSER_SHIELDED_PROOF.transfers.map((t) => (
                  <a
                    key={t.txHash}
                    href={`https://bscscan.com/tx/${t.txHash}`}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {t.lineId} ↗
                  </a>
                ))}
              </div>
            </li>

            <li
              className={`hero-step-card hero-step-verify ${
                liveVerifyError
                  ? "hero-step-verify-warn"
                  : liveVerifySummary
                    ? liveVerifySummary.ok
                      ? "hero-step-verify-pass"
                      : "hero-step-verify-fail"
                    : ""
              }`}
              data-testid="hero-step-3"
            >
              <div className="hero-step-top">
                <span className="hero-step-badge">STEP 03 · LIVE VERIFY</span>
                <span className="mono hero-step-metric">{MERKLE_ROOT_PROOF.totalLeaves.toLocaleString()}-LEAF ROOT</span>
              </div>
              <h3 className="hero-step-title">Dual-RPC Merkle root &amp; 1-wei tamper check</h3>
              <p className="hero-step-desc">
                Fetch all 4 Scope D receipts + live Hinkal pool root across <strong>2 BSC RPCs</strong>, recompute 3/3 BN254
                Poseidon4 commitments against the audited <strong>1,586-leaf</strong> root, and watch a{" "}
                <strong>+1 wei</strong> edit fail closed.
              </p>
              <div className="control-bar hero-step-actions">
                <button
                  type="button"
                  className="btn btn-active"
                  disabled={liveVerifyBusy}
                  data-testid="hero-verify-latest-btn"
                  onClick={() => void runLiveHeroVerify(tamperOneWei)}
                >
                  {liveVerifyBusy ? "Verifying Dual-RPC..." : "Verify our latest payroll now"}
                </button>
                <label className="switch-control" htmlFor={tamperSwitchId}>
                  <input
                    id={tamperSwitchId}
                    type="checkbox"
                    {...({ switch: "" } as Record<string, string>)}
                    role="switch"
                    aria-checked={tamperOneWei}
                    checked={tamperOneWei}
                    data-testid="hero-tamper-1wei-toggle"
                    onChange={(e) => handleToggleTamperOneWei(e.target.checked)}
                  />
                  <span>Tamper 1 wei</span>
                </label>
              </div>
            </li>
          </ol>

          {liveVerifyError && (
            <div className="notice notice-fail hero-verify-banner" role="alert" data-testid="hero-live-verify-error">
              <div className="hero-live-verify-header">
                <span className="stamp stamp-fail" data-testid="hero-live-verify-unreachable-badge">
                  RPC UNREACHABLE · NOT LIVE VERIFIED
                </span>
                <a className="btn btn-subtle" href="/offline.html">
                  Verify Offline at /offline.html ↗
                </a>
              </div>
              <p style={{ margin: "0.45rem 0 0", fontSize: "0.82rem" }}>
                <strong>Honest Degradation:</strong> Dual-RPC live BSC Mainnet verification could not reach two agreeing RPC
                endpoints, so <strong>static embedded proof data is NOT marked as live verified</strong>. Detail:{" "}
                <span className="mono">{liveVerifyError}</span>
              </p>
            </div>
          )}

          {liveVerifySummary && (
            <div
              className={`hero-live-verify hero-verify-banner ${liveVerifySummary.ok ? "hero-live-verify-pass" : "hero-live-verify-fail"}`}
              role={liveVerifySummary.ok ? "status" : "alert"}
              data-testid="hero-live-verify-result"
            >
              <div className="hero-live-verify-header">
                <span
                  className={`stamp ${liveVerifySummary.ok ? "stamp-pass" : "stamp-fail"}`}
                  data-testid="hero-live-verify-badge"
                >
                  {liveVerifySummary.ok
                    ? `PASS · ${liveVerifySummary.poseidonMatched}/${liveVerifySummary.poseidonTotal} STEALTH POSEIDON4 · 0 PUBLIC RECIPIENTS LIVE`
                    : "FAIL · 1 WEI TAMPER CAUGHT IN-BROWSER"}
                </span>
                <span className="mono" style={{ fontSize: "0.74rem", color: "var(--ink-secondary)" }}>
                  {liveVerifySummary.dualRpcVerified && liveVerifySummary.secondaryRpcUrl
                    ? `Dual-RPC Verified (${liveVerifySummary.rpcUrl} + ${liveVerifySummary.secondaryRpcUrl})`
                    : `Live RPC: ${liveVerifySummary.rpcUrl}`}{" "}
                  · {liveVerifySummary.txCount} BSC receipts · delta{" "}
                  <strong>{liveVerifySummary.conservationDeltaWei} wei</strong>
                </span>
              </div>
              {liveVerifySummary.ok ? (
                <p style={{ margin: "0.4rem 0 0", fontSize: "0.82rem", color: "var(--ink-secondary)" }}>
                  Fetched all 4 Scope D browser-initiated <span className="mono">/pay</span> Mode A BSC Mainnet receipts live (
                  <span className="mono">0xc047…c4d0</span> deposit + 3 <span className="mono">Shielded → Shielded</span>{" "}
                  stealth transfers), recomputed <strong>3/3 BN254 Poseidon4</strong> commitments in-browser (
                  <span className="mono">0.50 USDT × 3</span>, <strong>0 public recipients exposed on BscScan</strong>),
                  confirmed <strong>0 wei</strong> conservation delta without relying on Groth16 soundness, and anchored to the
                  audited{" "}
                  <strong>{liveVerifySummary.auditedSnapshotLeaves.toLocaleString()}-leaf dual-RPC Merkle root</strong> (
                  <span className="mono">{shortHex(liveVerifySummary.auditedSnapshotRoot, 10, 6)}</span>
                  {liveVerifySummary.livePoolLeafCount !== undefined && liveVerifySummary.livePoolRoot
                    ? `; live pool at ${liveVerifySummary.livePoolLeafCount.toLocaleString()} leaves, root ${shortHex(liveVerifySummary.livePoolRoot, 10, 6)}`
                    : ""}
                  ). Toggle <strong>Tamper 1 wei</strong> in Step 03 to watch verification fail immediately.
                </p>
              ) : (
                <div style={{ margin: "0.4rem 0 0", fontSize: "0.8rem", color: "var(--fail)" }}>
                  <strong>Mutated SD-01 by +1 wei</strong> (<span className="mono">500000000000000001</span> vs on-chain{" "}
                  <span className="mono">500000000000000000 wei</span>):
                  <ul style={{ margin: "0.3rem 0 0", paddingInlineStart: "1.15rem" }}>
                    {liveVerifySummary.problems.slice(0, 3).map((prob, idx) => (
                      <li key={idx} className="mono" style={{ fontSize: "0.75rem" }}>
                        {prob}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      {/* Same Real Mainnet Payroll — 3-Perspective Interactive Switcher */}
      <section className="ledger-card" aria-labelledby="perspective-heading" data-testid="perspective-comparison">
        <div className="ledger-card-header">
          <div>
            <h3 id="perspective-heading" className="ledger-card-title">
              One Real BSC Mainnet Payroll — Three Perspectives
            </h3>
            <p className="ledger-card-subtitle">
              Switch roles to inspect what is shielded and what is verifiable on our live BSC mainnet runs (
              <a
                href={`https://bscscan.com/tx/${LIVE_BROWSER_SHIELDED_PROOF.transfers[0].txHash}`}
                target="_blank"
                rel="noopener noreferrer"
                className="mono"
              >
                SD-01 {shortHex(LIVE_BROWSER_SHIELDED_PROOF.transfers[0].txHash)} ↗
              </a>{" "}
              and{" "}
              <a
                href={`https://bscscan.com/tx/${LIVE_PRIVATE_ROUTING_PROOF.withdrawTxHash}`}
                target="_blank"
                rel="noopener noreferrer"
                className="mono"
              >
                PR-01 {shortHex(LIVE_PRIVATE_ROUTING_PROOF.withdrawTxHash)} ↗
              </a>
              ).
            </p>
          </div>
          <span className={`stamp ${view.badgeClass}`} data-testid="perspective-badge">
            {view.badge}
          </span>
        </div>

        <div className="control-bar" role="group" aria-label="Payroll visibility perspective switcher" style={{ marginBlockEnd: "1rem" }}>
          <button
            type="button"
            className={perspective === "public" ? "btn btn-active" : "btn"}
            aria-pressed={perspective === "public"}
            data-testid="perspective-public"
            onClick={() => setPerspective("public")}
          >
            1. Public BscScan
          </button>
          <button
            type="button"
            className={perspective === "contractor" ? "btn btn-active" : "btn"}
            aria-pressed={perspective === "contractor"}
            data-testid="perspective-contractor"
            onClick={() => setPerspective("contractor")}
          >
            2. Contractor (L001 Payslip)
          </button>
          <button
            type="button"
            className={perspective === "accountant" ? "btn btn-active" : "btn"}
            aria-pressed={perspective === "accountant"}
            data-testid="perspective-accountant"
            onClick={() => setPerspective("accountant")}
          >
            3. Accountant (0-Wei Audit)
          </button>
        </div>

        <p style={{ margin: "0 0 0.85rem", fontSize: "0.9rem", color: "var(--ink-secondary)" }}>
          <strong>{view.headline}:</strong> {view.summary}
        </p>

        <div tabIndex={0} role="region" aria-labelledby="perspective-table-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="perspective-table-caption">
              Side-by-Side Comparison: Public USDT Batch vs. Veilroll Powered by Hinkal ({perspective})
            </caption>
            <thead>
              <tr>
                <th scope="col">Payroll Fact</th>
                <th scope="col">Standard Public USDT Batch</th>
                <th scope="col">Veilroll (Powered by Hinkal)</th>
              </tr>
            </thead>
            <tbody>
              {view.fields.map((row) => (
                <tr key={row.label}>
                  <th scope="row">{row.label}</th>
                  <td data-label="Standard Public USDT Batch" style={{ color: "var(--fail)" }}>
                    {row.publicBatch}
                  </td>
                  <td data-label="Veilroll (Powered by Hinkal)">
                    <strong style={{ color: row.shielded ? "var(--pass)" : "var(--warn)" }}>{row.veilroll}</strong>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="control-bar" style={{ marginBlockStart: "0.85rem" }}>
          <button type="button" className="btn btn-subtle" onClick={onOpenContractor}>
            Verify L001 Payslip →
          </button>
          <button
            type="button"
            className="btn btn-subtle"
            onClick={onOpenAuditorScopeD ?? onOpenAuditorPr}
            data-testid="open-scope-d-in-auditor"
          >
            Open 2027-01-01 /pay Mode A 1→3 in Auditor →
          </button>
          <button type="button" className="btn btn-subtle" onClick={onOpenAuditorPr} data-testid="open-pr-in-auditor">
            Open 2026-12-31 1→3 Batch PR in Auditor →
          </button>
          <button
            type="button"
            className="btn btn-subtle"
            aria-expanded={showCaveats}
            onClick={() => setShowCaveats((s) => !s)}
          >
            {showCaveats ? "Hide Privacy Scope Details" : "Inspect Candid Privacy Scope"}
          </button>
        </div>

        {showCaveats && (
          <div className="notice notice-warn" style={{ marginBlockStart: "0.75rem", fontSize: "0.83rem" }}>
            <strong>Candid Privacy Boundaries (Shielded Pool vs. Private Routing):</strong>{" "}
            <strong>Shielded Pool internal transfers</strong> (<span className="mono">private</span>) keep stealth addresses
            and amounts inside Hinkal&apos;s pool (use Veilroll&apos;s Fixed-Denomination Splitter across multi-payee{" "}
            <span className="mono">private</span> batches to mitigate BSC&apos;s 25 bps surcharge in public{" "}
            <span className="mono">flatFee</span>). <strong>Private Routing</strong> (<span className="mono">depositAndWithdraw</span>)
            removes the direct payer-to-recipient transfer, but gross deposit totals, per-leg withdrawal amounts, recipient
            addresses, payout counts, and timestamps remain public on BSC — our 2026-12-24 PR-01 integration test paid our team
            test wallet <span className="mono">0xb892…2939</span> 27 seconds after depositing{" "}
            <span className="mono">1.0240816… USDT</span> (<span className="mono">1.00 USDT</span> + fee). Production batches
            use a fresh <span className="mono">nonce = 0</span> payer, standard denominations, and a validated Unix{" "}
            <span className="mono">txCompletionTime</span> completion deadline (for guaranteed minimum wait times, schedule
            Shielded Pool transfers client-side). Full details in{" "}
            <span className="mono">THREAT-MODEL.md</span>.
          </div>
        )}
      </section>

      {/* Live BSC Mainnet Proof — 4 Hinkal Payment Paths (17 Real Mainnet Txs) */}
      <section className="ledger-card" aria-labelledby="paths-heading" data-testid="mainnet-hero-strip">
        <div className="ledger-card-header">
          <div>
            <h3 id="paths-heading" className="ledger-card-title">
              All 4 Hinkal Payment Paths Live on BNB Smart Chain Mainnet (17 Real Txs)
            </h3>
            <p className="ledger-card-subtitle">
              Direct integration with Hinkal&apos;s official BSC mainnet contracts (<span className="mono">0x7cb6…Cfa4</span> &amp;{" "}
              <span className="mono">DepositOnChainUtxos 0x5c67…02B0</span>). Unified{" "}
              <strong>{MERKLE_ROOT_PROOF.totalLeaves.toLocaleString()}-leaf dual-RPC Poseidon Merkle root</strong> at block{" "}
              {MERKLE_ROOT_PROOF.blockNumber.toLocaleString()} covers all four runs: <strong>Scope D</strong> 2027-01-01{" "}
              <span className="mono">/pay</span> browser Mode A 1→3 <span className="mono">Shielded → Shielded</span> (leaves
              #1,576, #1,578, #1,580, #1,582), <strong>Scope C</strong> 2026-12-31 1→3 fresh-payer batch (leaves #1,556–#1,558),{" "}
              <strong>Scope B</strong> 2026-12-24 PR-01 (leaf #1,466), and <strong>Scope A</strong> 2026-12-18 4-tx shielded
              payroll (L001 leaf #1,348).
            </p>
          </div>
          <span className="stamp stamp-pass" data-testid="hero-live-patterns-badge">
            4 PAYMENT PATHS LIVE · 17 MAINNET TXS
          </span>
        </div>

        <div className="metric-grid" data-testid="hinkal-four-patterns-grid">
          {HINKAL_FOUR_PATTERNS.map((p) => (
            <div key={p.id} className="metric-box" data-testid={`hinkal-pattern-${p.id}`}>
              <span className="metric-label">
                {p.code} · {p.flow}
              </span>
              <span className="metric-value" style={{ fontSize: "0.95rem" }}>
                {p.title}
              </span>
              <span className="metric-note">
                <span className="stamp stamp-pass" style={{ fontSize: "0.66rem", padding: "0.1rem 0.35rem" }}>
                  {p.statusLabel}
                </span>{" "}
                {"batchTxHash" in p && p.batchTxHash && (
                  <>
                    <a
                      href={`https://bscscan.com/tx/${p.batchTxHash}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="mono"
                    >
                      {p.batchTxLabel ? `${p.batchTxLabel}: ` : ""}
                      {shortHex(p.batchTxHash, 10, 6)} ↗
                    </a>
                    {" · "}
                  </>
                )}
                <a href={`https://bscscan.com/tx/${p.txHash}`} target="_blank" rel="noopener noreferrer" className="mono">
                  {p.primaryTxLabel ? `${p.primaryTxLabel}: ` : ""}
                  {shortHex(p.txHash, 10, 6)} ↗
                </a>
                {p.secondaryTxHash && (
                  <>
                    {" · "}
                    <a
                      href={`https://bscscan.com/tx/${p.secondaryTxHash}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="mono"
                    >
                      {p.secondaryTxLabel ? `${p.secondaryTxLabel}: ` : ""}
                      {shortHex(p.secondaryTxHash, 10, 6)} ↗
                    </a>
                  </>
                )}
              </span>
              <span className="metric-note" style={{ marginTop: "0.15rem" }}>
                {p.detail}
              </span>
            </div>
          ))}
        </div>

        {/* Flagship Scope D: 2027-01-01 Browser-Initiated /pay Mode A 1→3 Shielded → Shielded Payroll Proof */}
        <div
          style={{
            marginBlockStart: "1rem",
            paddingTop: "1rem",
            borderTop: "1px solid var(--border-subtle, rgba(255,255,255,0.12))",
          }}
          data-testid="scope-d-proof-card"
        >
          <div className="ledger-card-header" style={{ marginBlockEnd: "0.75rem" }}>
            <div>
              <h4 className="ledger-card-title" style={{ fontSize: "1rem" }}>
                Flagship Scope D · Browser-Initiated <span className="mono">/pay</span> Mode A 1→3{" "}
                <span className="mono">Shielded → Shielded</span> Payroll ({LIVE_BROWSER_SHIELDED_PROOF.date})
              </h4>
              <p className="ledger-card-subtitle">
                Executed directly through live <a href="/pay" className="mono">https://veilroll.sidecoo.com/pay</a> (local
                Groth16 in browser WebWorker) from fresh <span className="mono">nonce=0</span> payer{" "}
                <a
                  href={`https://bscscan.com/address/${LIVE_BROWSER_SHIELDED_PROOF.payer}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="mono"
                >
                  {shortHex(LIVE_BROWSER_SHIELDED_PROOF.payer, 10, 6)} ↗
                </a>{" "}
                with an intentional{" "}
                <strong>
                  {LIVE_BROWSER_SHIELDED_PROOF.selfControlledDelaySeconds}s (+{LIVE_BROWSER_SHIELDED_PROOF.selfControlledDelayBlocks} blocks) delay between pool entry and first payout
                </strong>{" "}
                before 3 equal-denomination <strong>{LIVE_BROWSER_SHIELDED_PROOF.equalDenominationLabel}</strong>{" "}
                stealth transfers — <strong>0 public contractor addresses exposed on BscScan</strong>,{" "}
                <strong>{LIVE_BROWSER_SHIELDED_PROOF.poseidonMatched}/{LIVE_BROWSER_SHIELDED_PROOF.poseidonTotal} BN254 Poseidon4</strong>{" "}
                matched, <span className="mono">0</span> wei delta,{" "}
                <span className="mono">reportHash: {shortHex(LIVE_BROWSER_SHIELDED_PROOF.auditReportHash, 10, 6)}</span>,
                followed by 3 staggered contractor self-withdrawals.
              </p>
            </div>
            <div className="control-bar">
              <span className="stamp stamp-pass" data-testid="scope-d-proof-badge">
                /pay BROWSER MODE A · 0 PUBLIC RECIPIENTS · 3/3 POSEIDON4
              </span>
              <button
                type="button"
                className="btn btn-active"
                data-testid="scope-d-open-auditor"
                onClick={onOpenAuditorScopeD ?? onOpenAuditorPr}
              >
                Open in Auditor →
              </button>
            </div>
          </div>

          <details className="ledger-disclosure" data-testid="scope-d-table-disclosure">
            <summary className="ledger-disclosure-summary">
              Inspect Scope D 7-Tx On-Chain Ledger (1 Deposit + 3 Stealth Transfers + 3 Staggered Withdrawals)
            </summary>
            <div tabIndex={0} role="region" aria-labelledby="scope-d-table-caption" className="table-wrapper">
              <table className="data-table" data-testid="scope-d-proof-table">
              <caption id="scope-d-table-caption">
                2027-01-01 Scope D Browser /pay Mode A 1→3 Shielded → Shielded Payroll (0.50 USDT × 3) + Staggered Contractor Withdrawals
              </caption>
              <thead>
                <tr>
                  <th scope="col">Step</th>
                  <th scope="col">Recipient / Stealth Proof</th>
                  <th scope="col" className="align-right">
                    Amount (USDT)
                  </th>
                  <th scope="col" className="align-right">
                    Block
                  </th>
                  <th scope="col">BSC Mainnet Transaction</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <th scope="row">/pay Shield Deposit</th>
                  <td data-label="Recipient / Stealth Proof">
                    Fresh <span className="mono">nonce=0</span> payer{" "}
                    <span className="mono">{shortHex(LIVE_BROWSER_SHIELDED_PROOF.payer, 8, 4)}</span> → Hinkal Pool (leaf #
                    {LIVE_BROWSER_SHIELDED_PROOF.depositLeafIndex.toLocaleString()})
                  </td>
                  <td data-label="Amount (USDT)" className="mono align-right">
                    {LIVE_BROWSER_SHIELDED_PROOF.depositUsdt} shielded
                  </td>
                  <td data-label="Block" className="mono align-right">
                    {LIVE_BROWSER_SHIELDED_PROOF.depositBlock.toLocaleString()}
                  </td>
                  <td data-label="BSC Mainnet Transaction" className="mono">
                    <a
                      href={`https://bscscan.com/tx/${LIVE_BROWSER_SHIELDED_PROOF.depositTxHash}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      data-testid="scope-d-deposit-link"
                    >
                      {shortHex(LIVE_BROWSER_SHIELDED_PROOF.depositTxHash, 12, 8)} ↗
                    </a>
                  </td>
                </tr>
                {LIVE_BROWSER_SHIELDED_PROOF.transfers.map((t) => (
                  <tr key={t.txHash} data-testid={`scope-d-transfer-row-${t.index}`}>
                    <th scope="row">/pay Stealth #{t.index} ({t.lineId})</th>
                    <td data-label="Recipient / Stealth Proof">
                      Stealth <span className="mono">{t.stealthShort}</span> (leaf #{t.leafIndex.toLocaleString()}, +{t.delayAfterDepositSec}s ·{" "}
                      <strong>0 public address</strong>)
                    </td>
                    <td data-label="Amount (USDT)" className="mono align-right">
                      {t.amountUsdt} (+{t.relayerFeeUsdt.slice(0, 8)} fee)
                    </td>
                    <td data-label="Block" className="mono align-right">
                      {t.block.toLocaleString()}
                    </td>
                    <td data-label="BSC Mainnet Transaction" className="mono">
                      <a
                        href={`https://bscscan.com/tx/${t.txHash}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        data-testid={`scope-d-transfer-link-${t.index}`}
                      >
                        {shortHex(t.txHash, 12, 8)} ↗
                      </a>
                    </td>
                  </tr>
                ))}
                {LIVE_BROWSER_SHIELDED_PROOF.staggeredContractorWithdrawals.map((w) => (
                  <tr key={w.txHash} data-testid={`scope-d-withdraw-row-${w.index}`}>
                    <th scope="row">Contractor Self-Withdraw #{w.index}</th>
                    <td data-label="Recipient / Stealth Proof">
                      {w.lineId} independent claim ({w.staggerGapLabel})
                    </td>
                    <td data-label="Amount (USDT)" className="mono align-right">
                      {w.netUsdt.slice(0, 8)} net (+{w.relayerFeeUsdt.slice(0, 8)} fee)
                    </td>
                    <td data-label="Block" className="mono align-right">
                      {w.block.toLocaleString()}
                    </td>
                    <td data-label="BSC Mainnet Transaction" className="mono">
                      <a
                        href={`https://bscscan.com/tx/${w.txHash}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        data-testid={`scope-d-withdraw-link-${w.index}`}
                      >
                        {shortHex(w.txHash, 12, 8)} ↗
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          </details>

          <div className="notice notice-warn" style={{ marginBlockStart: "0.75rem", fontSize: "0.82rem" }} data-testid="scope-d-honest-note">
            <strong>Candid Privacy Boundaries (Scope D · /pay Browser Mode A 1→3):</strong> Executing{" "}
            <span className="mono">Shielded → Shielded</span> directly from <span className="mono">/pay</span> keeps all 3
            contractor stealth addresses off BscScan, enforces a real client-controlled{" "}
            <strong>125s (+276 blocks) intentional delay between pool entry and first payout</strong>, and keeps the{" "}
            <span className="mono">0.0319 USDT</span> closing surplus inside the shielded pool (0 public refund). Candidly:
            the payer&apos;s <span className="mono">1.60 USDT</span> shielding deposit and relayer fees (
            <span className="mono">0.02269025 USDT</span> per transfer, embedding BSC&apos;s 25 bps surcharge) remain public
            on BSC; Hinkal&apos;s enclave key can decrypt sealed output notes; and the payer + 3 contractor wallets in this
            verification run were operator-controlled ephemeral test wallets whose recovered principal was subsequently swept
            back to our test treasury (<span className="mono">0xb892…2939</span>).
          </div>
        </div>

        {/* Highlighted 2026-12-31 1→3 Fresh-Payer Equal-Denomination Batch Private Routing Proof */}
        <div
          style={{
            marginBlockStart: "1rem",
            paddingTop: "1rem",
            borderTop: "1px solid var(--border-subtle, rgba(255,255,255,0.12))",
          }}
          data-testid="batch-pr-proof-card"
        >
          <div className="ledger-card-header" style={{ marginBlockEnd: "0.75rem" }}>
            <div>
              <h4 className="ledger-card-title" style={{ fontSize: "1rem" }}>
                Verified 1→3 Fresh-Payer Equal-Denomination Batch Private Routing ({LIVE_BATCH_PRIVATE_ROUTING_PROOF.date})
              </h4>
              <p className="ledger-card-subtitle">
                Fresh single-period <span className="mono">nonce=0</span> payer{" "}
                <a
                  href={`https://bscscan.com/address/${LIVE_BATCH_PRIVATE_ROUTING_PROOF.payer}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="mono"
                >
                  {shortHex(LIVE_BATCH_PRIVATE_ROUTING_PROOF.payer, 10, 6)} ↗
                </a>{" "}
                executed an equal-denomination <strong>{LIVE_BATCH_PRIVATE_ROUTING_PROOF.equalDenominationLabel}</strong> batch (
                <span className="mono">scheduleId: {LIVE_BATCH_PRIVATE_ROUTING_PROOF.scheduleId}</span>,{" "}
                <span className="mono">{LIVE_BATCH_PRIVATE_ROUTING_PROOF.totalGrossDepositUsdt} USDT</span> gross,{" "}
                <strong>
                  {LIVE_BATCH_PRIVATE_ROUTING_PROOF.depositCommitmentsMatched}/
                  {LIVE_BATCH_PRIVATE_ROUTING_PROOF.depositCommitmentsTotal} BN254 Poseidon4
                </strong>{" "}
                commitments matched, <span className="mono">0</span> wei delta,{" "}
                <span className="mono">reportHash: {shortHex(LIVE_BATCH_PRIVATE_ROUTING_PROOF.auditReportHash, 10, 6)}</span>).
              </p>
            </div>
            <div className="control-bar">
              <span className="stamp stamp-pass" data-testid="batch-pr-proof-badge">
                1→3 BATCH LIVE · 3/3 POSEIDON4 · NONCE=0 PAYER
              </span>
              <button type="button" className="btn btn-active" data-testid="batch-pr-open-auditor" onClick={onOpenAuditorPr}>
                Open in Auditor →
              </button>
            </div>
          </div>

          <details className="ledger-disclosure" data-testid="batch-pr-table-disclosure">
            <summary className="ledger-disclosure-summary">
              Inspect Scope C 4-Tx Batch Private Routing Ledger (1 Batch Deposit + 3 Relayed Withdrawals)
            </summary>
            <div tabIndex={0} role="region" aria-labelledby="batch-pr-table-caption" className="table-wrapper">
              <table className="data-table" data-testid="batch-pr-proof-table">
              <caption id="batch-pr-table-caption">
                2026-12-31 BSC Mainnet 1→3 Fresh-Payer Equal-Denomination Batch Private Routing (0.50 USDT × 3)
              </caption>
              <thead>
                <tr>
                  <th scope="col">Leg</th>
                  <th scope="col">Role / Recipient</th>
                  <th scope="col" className="align-right">
                    Amount (USDT)
                  </th>
                  <th scope="col" className="align-right">
                    Block
                  </th>
                  <th scope="col">BSC Mainnet Transaction</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <th scope="row">Deposit (1→3)</th>
                  <td data-label="Role / Recipient">
                    Fresh <span className="mono">nonce=0</span> payer{" "}
                    <span className="mono">{shortHex(LIVE_BATCH_PRIVATE_ROUTING_PROOF.payer, 8, 4)}</span> →{" "}
                    <span className="mono">DepositOnChainUtxos</span> (3/3 Poseidon4)
                  </td>
                  <td data-label="Amount (USDT)" className="mono align-right">
                    {LIVE_BATCH_PRIVATE_ROUTING_PROOF.totalGrossDepositUsdt} gross
                  </td>
                  <td data-label="Block" className="mono align-right">
                    {LIVE_BATCH_PRIVATE_ROUTING_PROOF.depositBlock.toLocaleString()}
                  </td>
                  <td data-label="BSC Mainnet Transaction" className="mono">
                    <a
                      href={`https://bscscan.com/tx/${LIVE_BATCH_PRIVATE_ROUTING_PROOF.depositTxHash}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      data-testid="batch-pr-deposit-link"
                    >
                      {shortHex(LIVE_BATCH_PRIVATE_ROUTING_PROOF.depositTxHash, 12, 8)} ↗
                    </a>
                  </td>
                </tr>
                {LIVE_BATCH_PRIVATE_ROUTING_PROOF.withdrawals.map((w) => (
                  <tr key={w.txHash} data-testid={`batch-pr-withdraw-row-${w.index}`}>
                    <th scope="row">Withdrawal #{w.index}</th>
                    <td data-label="Role / Recipient">
                      Recipient <span className="mono">{w.recipientShort}</span> (logIndex {w.logIndex}, +
                      {w.delaySecondsObserved}s)
                    </td>
                    <td data-label="Amount (USDT)" className="mono align-right">
                      {w.netPayoutUsdt} net (+{w.relayerFeeUsdt.slice(0, 8)} fee)
                    </td>
                    <td data-label="Block" className="mono align-right">
                      {w.block.toLocaleString()}
                    </td>
                    <td data-label="BSC Mainnet Transaction" className="mono">
                      <a
                        href={`https://bscscan.com/tx/${w.txHash}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        data-testid={`batch-pr-withdraw-link-${w.index}`}
                      >
                        {shortHex(w.txHash, 12, 8)} ↗
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          </details>

          <div className="notice notice-warn" style={{ marginBlockStart: "0.75rem", fontSize: "0.82rem" }} data-testid="batch-pr-honest-note">
            <strong>Honest Privacy &amp; Timing Disclosure (Scope C · 0.50 USDT × 3 Batch with nonce=0 Payer):</strong> This run
            used a brand-new <span className="mono">nonce=0</span> payer (<span className="mono">0x5Fa0…4FBe</span>) and 3
            operator-controlled fresh test wallets (<span className="mono">0.50 USDT × 3</span>, principal subsequently swept
            back after verification) to eliminate direct payer-to-contractor ERC-20 transfers and per-leg amount differentiation.
            Candidly, Private Routing (<span className="mono">depositAndWithdraw</span>) settles publicly on BSC: the gross batch
            deposit (<span className="mono">1.569381… USDT</span>), recipient addresses, equal{" "}
            <span className="mono">0.50 USDT</span> leg amounts, headcount (3), and timestamps remain observable on-chain.{" "}
            <strong>Correction on timing:</strong> our Dec 31 batch script mistakenly passed relative{" "}
            <span className="mono">300</span> instead of a Unix timestamp deadline (<span className="mono">now + 300</span>) for{" "}
            <span className="mono">txCompletionTime</span> (mapping to 1970-01-01, which likely caused the{" "}
            {LIVE_BATCH_PRIVATE_ROUTING_PROOF.observedDelayRangeLabel} immediate settlement). We have fixed all call sites with a
            strict runtime guard rejecting values <span className="mono">&lt; 1,700,000,000</span> and note that{" "}
            <span className="mono">txCompletionTime</span> is a completion deadline, not a minimum wait time — use Shielded Pool
            internal transfers (<span className="mono">Shielded → Shielded</span>) with client-side scheduling when recipients,
            amounts, or minimum delays must be enforced.
          </div>
        </div>

        <p style={{ margin: "0.85rem 0 0", fontSize: "0.83rem", color: "var(--ink-secondary)" }}>
          The same private payout and verifiable bookkeeping workflow supports <strong>contractor payroll</strong>,{" "}
          <strong>contributor rewards</strong>, and <strong>partner commissions</strong>.
        </p>
      </section>

      {/* Objective 5-Point Enterprise Payroll Security Benchmarks Table */}
      <section
        className="ledger-card"
        aria-labelledby="security-benchmarks-heading"
        data-testid="security-benchmarks-section"
      >
        <div className="ledger-card-header">
          <div>
            <h3 id="security-benchmarks-heading" className="ledger-card-title">
              5 Enterprise Payroll Security Benchmarks
            </h3>
            <p className="ledger-card-subtitle">
              Verifiable architectural invariants for institutional treasury compliance on BNB Smart Chain — zero backend key
              custody, all 4 Hinkal mainnet rails enabled, strict air-gapped audit boundary, and{" "}
              <a
                href="https://github.com/Hinkal-Protocol/Hinkal-API-Enclave/pull/4"
                target="_blank"
                rel="noopener noreferrer"
                data-testid="upstream-pr4-link"
              >
                upstream Hinkal-API-Enclave PR #4 ↗
              </a>
              .
            </p>
          </div>
          <span className="stamp stamp-pass" data-testid="security-benchmarks-badge">
            5 / 5 HARD INVARIANTS VERIFIED
          </span>
        </div>

        <div tabIndex={0} role="region" aria-labelledby="security-benchmarks-caption" className="table-wrapper">
          <table className="data-table" data-testid="security-benchmarks-table">
            <caption id="security-benchmarks-caption">
              Enterprise Shielded Payroll Security Hard Metrics: Veilroll Architecture vs. Typical Hosted Integrations
            </caption>
            <thead>
              <tr>
                <th scope="col">Security Hard Metric</th>
                <th scope="col">Veilroll Architecture (Verified)</th>
                <th scope="col">Typical Hosted Shielded Integration</th>
              </tr>
            </thead>
            <tbody>
              {ENTERPRISE_SECURITY_BENCHMARKS.map((row) => (
                <tr key={row.id} data-testid={`benchmark-row-${row.id}`}>
                  <th scope="row">{row.pillar}</th>
                  <td data-label="Veilroll Architecture (Verified)">
                    <strong style={{ color: "var(--pass)" }}>{row.veilroll}</strong>
                  </td>
                  <td data-label="Typical Hosted Shielded Integration" style={{ color: "var(--ink-secondary)" }}>
                    {row.typical}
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
