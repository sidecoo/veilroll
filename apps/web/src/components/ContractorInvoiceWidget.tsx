import { useEffect, useId, useMemo, useRef, useState } from "react";
import { USDT_BSC } from "@veilroll/core/src/index.js";
import { PRIVATE_ADDR_1 } from "../lib/auditor";
import {
  buildContractorInvoiceLink,
  parseContractorInvoiceLink,
  type InvoiceRail,
  type VerifiedContractorInvoice,
} from "../lib/invoiceLink";
import { buildStandaloneQrSvgDocument, encodeQrCode } from "../lib/localQrSvg";

const SAMPLE_BSC_ADDR = "0x2222222222222222222222222222222222222222";
const DENOM_PRESETS = ["0.50", "1.00", "10", "250"];

export interface ContractorInvoiceWidgetProps {
  onImportInvoice: (invoice: VerifiedContractorInvoice, source: "direct_append" | "pasted_link") => void;
  autoFocusTrigger?: number;
}

function legacyCopyFallback(text: string): boolean {
  const field = document.createElement("textarea");
  field.value = text;
  field.setAttribute("readonly", "");
  field.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
  document.body.appendChild(field);
  field.select();
  try {
    return document.execCommand("copy");
  } finally {
    field.remove();
  }
}

function makeInvoiceSalt(): string {
  const bytes = new Uint8Array(6);
  if (typeof crypto !== "undefined" && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function ContractorInvoiceWidget({ onImportInvoice, autoFocusTrigger }: ContractorInvoiceWidgetProps) {
  const sectionRef = useRef<HTMLElement | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastAnnouncementRef = useRef<string>("");
  const baseId = useId();

  const [payee, setPayee] = useState("Protocol Security Contractor");
  const [method, setMethod] = useState<InvoiceRail>("private_routing");
  const [amount, setAmount] = useState("0.50");
  const [address, setAddress] = useState(SAMPLE_BSC_ADDR);
  const [memo, setMemo] = useState("2026-12 milestone invoice");
  const [invoiceSalt, setInvoiceSalt] = useState(() => makeInvoiceSalt());
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const [formLiveError, setFormLiveError] = useState("");

  // Copy button feedback state (modern-web-guidance/copy-button: never disable during feedback, outside live region)
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const [copyTipText, setCopyTipText] = useState("");

  // Finance paste-and-verify input
  const [pasteInput, setPasteInput] = useState("");
  const [pasteStatus, setPasteStatus] = useState<{ ok: boolean; message: string } | null>(null);

  useEffect(() => {
    if (autoFocusTrigger && autoFocusTrigger > 0 && sectionRef.current) {
      sectionRef.current.scrollIntoView?.({ behavior: "smooth", block: "start" });
      sectionRef.current.focus?.();
    }
  }, [autoFocusTrigger]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const basePayUrl = useMemo(() => {
    if (typeof window !== "undefined" && window.location?.origin && window.location.origin !== "null") {
      return `${window.location.origin}/pay`;
    }
    return "https://veilroll.sidecoo.com/pay";
  }, []);

  const built = useMemo(() => {
    try {
      const link = buildContractorInvoiceLink(
        {
          payee,
          method,
          address,
          token: USDT_BSC,
          amount,
          memo,
          invoiceSalt,
        },
        basePayUrl,
      );
      const qr = encodeQrCode(link.url);
      return { ok: true as const, link, qr, error: null };
    } catch (e) {
      return { ok: false as const, link: null, qr: null, error: (e as Error).message };
    }
  }, [payee, method, address, amount, memo, invoiceSalt, basePayUrl]);

  const payeeInvalid = Boolean(touched.payee) && payee.trim().length === 0;
  const amountInvalid = Boolean(touched.amount) && !/^\d+(\.\d{1,18})?$/.test(amount.trim());
  const addressInvalid = Boolean(touched.address) && !built.ok && Boolean(built.error?.toLowerCase().includes("address") || built.error?.toLowerCase().includes("private"));

  const announceFieldError = (fieldLabel: string, msg: string) => {
    setFormLiveError(msg ? `${fieldLabel}: ${msg}` : "");
  };

  const reportCopyOutcome = (ok: boolean) => {
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    let msg = ok ? "Copied" : "Copy failed";
    if (msg === lastAnnouncementRef.current) msg += "\u00A0";
    lastAnnouncementRef.current = msg;
    setCopyState(ok ? "copied" : "failed");
    setCopyTipText(msg);
    copyTimerRef.current = setTimeout(() => {
      setCopyState("idle");
      setCopyTipText("");
    }, 2000);
  };

  const handleCopyInvoiceLink = async () => {
    if (!built.ok || !built.link) return;
    const text = built.link.url;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        reportCopyOutcome(true);
      } else if (legacyCopyFallback(text)) {
        reportCopyOutcome(true);
      } else {
        reportCopyOutcome(false);
      }
    } catch {
      if (legacyCopyFallback(text)) reportCopyOutcome(true);
      else reportCopyOutcome(false);
    }
  };

  const handleDownloadQrSvg = () => {
    if (!built.ok || !built.qr || !built.link) return;
    const svgDoc = buildStandaloneQrSvgDocument(
      built.qr,
      `Veilroll Shielded Invoice — ${built.link.invoice.payee} (${built.link.invoice.amount} USDT)`,
    );
    const blob = new Blob([svgDoc], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `veilroll-invoice-${built.link.invoice.checksum.slice(0, 8)}.svg`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleVerifyAndImportPasted = (rawOverride?: string) => {
    const raw = rawOverride ?? pasteInput;
    const res = parseContractorInvoiceLink(raw);
    if (!res.ok) {
      setPasteStatus({ ok: false, message: res.error });
      return;
    }
    onImportInvoice(res.invoice, "pasted_link");
    setPasteStatus({
      ok: true,
      message: `Verified checksum ${res.invoice.checksum} and imported ${res.invoice.payee} (${res.invoice.amount} USDT, ${res.invoice.method}) into the /pay payroll manifest.`,
    });
  };

  const handleSimulateTamperedLink = () => {
    if (!built.ok || !built.link) return;
    // Flip last hex digit of the checksum suffix to prove fail-closed integrity rejection
    const tamperedUrl = built.link.url.slice(0, -1) + (built.link.url.endsWith("f") ? "0" : "f");
    setPasteInput(tamperedUrl);
    handleVerifyAndImportPasted(tamperedUrl);
  };

  const payeeId = `${baseId}-payee`;
  const payeeErrId = `${baseId}-payee-err`;
  const amountId = `${baseId}-amount`;
  const amountErrId = `${baseId}-amount-err`;
  const addrId = `${baseId}-addr`;
  const addrErrId = `${baseId}-addr-err`;
  const memoId = `${baseId}-memo`;
  const railId = `${baseId}-rail`;
  const urlCodeId = `${baseId}-invoice-url`;
  const pasteId = `${baseId}-paste-invoice`;

  return (
    <section
      ref={sectionRef}
      tabIndex={-1}
      className="ledger-card invoice-request-card"
      aria-labelledby="contractor-invoice-heading"
      data-testid="contractor-invoice-widget"
    >
      <div className="ledger-card-header">
        <div>
          <h3 id="contractor-invoice-heading" className="ledger-card-title">
            Request Shielded Payment (Contractor Invoice Link &amp; Local SVG QR)
          </h3>
          <p className="ledger-card-subtitle">
            Contractors generate a <span className="mono">#invoice=</span> URL fragment with a{" "}
            <strong>SHA-256 integrity/typo checksum</strong> and <strong>100% local ISO 18004 SVG QR Code</strong> (zero
            external QR APIs, zero server logs). The checksum catches copy-paste typos and URL truncation (it is not an EIP-191
            identity signature — confirm payout addresses out-of-band before signing).
          </p>
        </div>
        <span className="stamp stamp-pass" data-testid="invoice-local-qr-badge">
          LOCAL SVG QR · 0 EXTERNAL APIS
        </span>
      </div>

      <div className="visually-hidden" aria-live="polite">
        {formLiveError}
      </div>

      <div className="split-grid">
        {/* Left column: Contractor invoice form */}
        <form className="invoice-form-stack" onSubmit={(e) => e.preventDefault()} noValidate>
          <div className="form-grid">
            <div className="field">
              <label htmlFor={payeeId}>Contractor Name / Role</label>
              <span className="field-hint">Embedded in manifest leafHash &amp; payslip</span>
              <input
                id={payeeId}
                type="text"
                required
                maxLength={64}
                value={payee}
                data-testid="invoice-payee-input"
                aria-invalid={payeeInvalid ? "true" : "false"}
                aria-describedby={payeeInvalid ? payeeErrId : undefined}
                onBlur={() => {
                  setTouched((t) => ({ ...t, payee: true }));
                  announceFieldError("Contractor Name", payee.trim() ? "" : "Enter a contractor name.");
                }}
                onChange={(e) => setPayee(e.target.value)}
              />
              {payeeInvalid && (
                <div id={payeeErrId} className="field-error" style={{ display: "block" }}>
                  Enter a contractor name (up to 64 characters).
                </div>
              )}
            </div>

            <div className="field">
              <label htmlFor={railId}>Hinkal Payout Rail</label>
              <span className="field-hint">Private Routing (BSC 0x) or Shielded Pool (Mode B)</span>
              <select
                id={railId}
                data-testid="invoice-rail-select"
                value={method}
                onChange={(e) => {
                  const next = e.target.value as InvoiceRail;
                  setMethod(next);
                  if (next === "private" && address === SAMPLE_BSC_ADDR) {
                    setAddress(PRIVATE_ADDR_1);
                  } else if (next === "private_routing" && address === PRIVATE_ADDR_1) {
                    setAddress(SAMPLE_BSC_ADDR);
                  }
                }}
              >
                <option value="private_routing">Private Routing (BSC 0x Address · depositAndWithdraw)</option>
                <option value="private">Hinkal Shielded Address (Mode B · Shielded → Shielded)</option>
              </select>
            </div>
          </div>

          <div className="form-grid">
            <div className="field">
              <label htmlFor={amountId}>Amount (USDT · BSC-USD)</label>
              <span className="field-hint">Standard denominations improve anonymity sets</span>
              <input
                id={amountId}
                type="text"
                inputMode="decimal"
                required
                pattern="^\d+(\.\d{1,18})?$"
                value={amount}
                data-testid="invoice-amount-input"
                aria-invalid={amountInvalid ? "true" : "false"}
                aria-describedby={amountInvalid ? amountErrId : undefined}
                onBlur={() => {
                  setTouched((t) => ({ ...t, amount: true }));
                  announceFieldError(
                    "Amount",
                    /^\d+(\.\d{1,18})?$/.test(amount.trim()) ? "" : "Enter a positive decimal USDT amount.",
                  );
                }}
                onChange={(e) => setAmount(e.target.value)}
              />
              {amountInvalid && (
                <div id={amountErrId} className="field-error" style={{ display: "block" }}>
                  Enter a positive decimal USDT amount (e.g. 0.50 or 250).
                </div>
              )}
              <div className="control-bar" style={{ marginBlockStart: "0.35rem" }}>
                {DENOM_PRESETS.map((d) => (
                  <button
                    key={d}
                    type="button"
                    className={amount === d ? "btn btn-active" : "btn btn-subtle"}
                    style={{ padding: "0.2rem 0.5rem", fontSize: "0.76rem" }}
                    onClick={() => setAmount(d)}
                  >
                    {d} USDT
                  </button>
                ))}
              </div>
            </div>

            <div className="field">
              <label htmlFor={memoId}>Invoice Memo (Optional)</label>
              <span className="field-hint">Sprint, milestone, or invoice ID (max 96 chars)</span>
              <input
                id={memoId}
                type="text"
                maxLength={96}
                value={memo}
                data-testid="invoice-memo-input"
                onChange={(e) => setMemo(e.target.value)}
              />
              <span className="field-hint mono" style={{ marginTop: "0.2rem" }}>
                Token: USDT ({USDT_BSC.slice(0, 10)}…{USDT_BSC.slice(-6)})
              </span>
            </div>
          </div>

          <div className="field">
            <label htmlFor={addrId}>
              {method === "private"
                ? "Hinkal Shielded Address (stealth,H0x,H0y,H1x,H1y,encKey)"
                : "Contractor BSC Payout Address (0x...)"}
            </label>
            <input
              id={addrId}
              type="text"
              required
              value={address}
              data-testid="invoice-address-input"
              aria-invalid={addressInvalid ? "true" : "false"}
              aria-describedby={addressInvalid ? addrErrId : undefined}
              onBlur={() => {
                setTouched((t) => ({ ...t, address: true }));
                if (!built.ok && built.error) announceFieldError("Recipient Address", built.error);
              }}
              onChange={(e) => setAddress(e.target.value)}
            />
            {addressInvalid && built.error && (
              <div id={addrErrId} className="field-error" style={{ display: "block" }}>
                {built.error}
              </div>
            )}
            <div className="control-bar" style={{ marginBlockStart: "0.35rem" }}>
              <button
                type="button"
                className="btn btn-subtle"
                data-testid="invoice-sample-bsc"
                onClick={() => {
                  setMethod("private_routing");
                  setAddress(SAMPLE_BSC_ADDR);
                }}
              >
                Sample BSC Address (Private Routing)
              </button>
              <button
                type="button"
                className="btn btn-subtle"
                data-testid="invoice-sample-shielded"
                onClick={() => {
                  setMethod("private");
                  setAddress(PRIVATE_ADDR_1);
                }}
              >
                Sample Hinkal Shielded Address (Mode B)
              </button>
            </div>
          </div>

          {!built.ok && built.error && (
            <div className="notice notice-fail" role="alert" data-testid="invoice-build-error">
              <strong>Invoice Validation:</strong> {built.error}
            </div>
          )}

          {/* Finance paste / tamper verification box */}
          <div className="field" style={{ borderTop: "1px solid var(--rule)", paddingTop: "0.85rem" }}>
            <label htmlFor={pasteId}>Finance: Paste &amp; Verify Contractor Invoice Link</label>
            <span className="field-hint">
              Paste any <span className="mono">#invoice=</span> URL to verify its SHA-256 checksum and append it to the
              payroll table.
            </span>
            <input
              id={pasteId}
              type="text"
              placeholder="https://veilroll.sidecoo.com/pay#invoice=..."
              value={pasteInput}
              data-testid="invoice-paste-input"
              onChange={(e) => setPasteInput(e.target.value)}
            />
            <div className="control-bar" style={{ marginBlockStart: "0.4rem" }}>
              <button
                type="button"
                className="btn"
                data-testid="invoice-verify-paste-btn"
                disabled={!pasteInput.trim()}
                onClick={() => handleVerifyAndImportPasted()}
              >
                Verify Checksum &amp; Import Link
              </button>
              <button
                type="button"
                className="btn btn-subtle"
                data-testid="invoice-test-tamper-btn"
                disabled={!built.ok}
                onClick={handleSimulateTamperedLink}
              >
                Test Corrupted Checksum (1-Char Flip)
              </button>
              <button
                type="button"
                className="btn btn-subtle"
                data-testid="invoice-rotate-salt-btn"
                onClick={() => setInvoiceSalt(makeInvoiceSalt())}
              >
                New Invoice Salt ({invoiceSalt.slice(0, 6)})
              </button>
            </div>
            {pasteStatus && (
              <div
                className={`notice ${pasteStatus.ok ? "notice-pass" : "notice-fail"}`}
                role={pasteStatus.ok ? "status" : "alert"}
                data-testid="invoice-paste-status"
                style={{ marginBlockStart: "0.5rem" }}
              >
                {pasteStatus.message}
              </div>
            )}
          </div>
        </form>

        {/* Right column: Integrity-checksummed URL + Local SVG QR Code */}
        <div className="invoice-qr-panel">
          {built.ok && built.link && built.qr ? (
            <>
              <div className="invoice-qr-frame">
                <svg
                  className="invoice-qr-svg"
                  viewBox={`0 0 ${built.qr.totalSize} ${built.qr.totalSize}`}
                  role="img"
                  aria-label={`Local SVG QR code for ${built.link.invoice.payee} requesting ${built.link.invoice.amount} USDT via ${built.link.invoice.method}`}
                  data-testid="invoice-local-qr-svg"
                  shapeRendering="crispEdges"
                >
                  <rect width={built.qr.totalSize} height={built.qr.totalSize} fill="#ffffff" />
                  <path d={built.qr.svgPath} fill="#0e2238" />
                </svg>
                <div className="invoice-qr-meta">
                  <span className="stamp stamp-neutral">
                    ISO 18004 QR V{built.qr.version}-{built.qr.ecc} ({built.qr.size}×{built.qr.size})
                  </span>
                  <span className="mono" style={{ fontSize: "0.74rem", color: "var(--ink-secondary)" }}>
                    Checksum: <strong data-testid="invoice-checksum">{built.link.invoice.checksum}</strong>
                  </span>
                  <span style={{ fontSize: "0.76rem", color: "var(--ink-secondary)" }}>
                    {built.link.invoice.payee} · <strong>{built.link.invoice.amount} USDT</strong> (
                    <span className="mono">{built.link.invoice.method}</span>)
                  </span>
                </div>
              </div>

              <div className="tri-check-box" style={{ marginBlockStart: "0.75rem" }}>
                <div className="tri-row">
                  <span className="tri-label">Integrity/Typo Checksum Hash Link (#invoice= · Never Sent to Server)</span>
                </div>
                <code id={urlCodeId} className="hash-pill" data-testid="invoice-generated-url">
                  {built.link.url}
                </code>
              </div>

              <div className="control-bar" style={{ marginBlockStart: "0.75rem" }}>
                <span className="copy-control">
                  <button
                    type="button"
                    className="btn btn-active copy-action-btn"
                    data-testid="invoice-copy-link-btn"
                    data-copied={copyState === "copied" ? "" : undefined}
                    data-failed={copyState === "failed" ? "" : undefined}
                    onClick={() => void handleCopyInvoiceLink()}
                  >
                    {copyState === "copied" ? "✓ Link Copied" : copyState === "failed" ? "Copy Failed" : "Copy Invoice Link"}
                  </button>
                  <span className={`copy-tip ${copyTipText ? "copy-tip-visible" : ""}`} role="status">
                    {copyTipText}
                  </span>
                </span>
                <button
                  type="button"
                  className="btn"
                  data-testid="invoice-append-to-pay-btn"
                  onClick={() => onImportInvoice(built.link.invoice, "direct_append")}
                >
                  Append to /pay Payroll Table →
                </button>
                <button
                  type="button"
                  className="btn btn-subtle"
                  data-testid="invoice-download-qr-svg-btn"
                  onClick={handleDownloadQrSvg}
                >
                  Download SVG QR
                </button>
              </div>
            </>
          ) : (
            <div className="notice notice-warn">
              Fill a valid contractor name, USDT amount, and payout address to generate the integrity-checksummed invoice link
              and local SVG QR code.
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
