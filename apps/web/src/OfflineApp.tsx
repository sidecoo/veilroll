import { useRef, useState, type KeyboardEvent } from "react";
import { AuditorWorkbench } from "./components/AuditorWorkbench";
import { ContractorProofPage } from "./components/ContractorProofPage";
import { PublicEvidencePage } from "./components/PublicEvidencePage";
import { DEMO_VIDEO_URL, REPO_URL } from "./data/verifiedEvidence";

type OfflineTabId = "auditor" | "contractor" | "evidence";

const OFFLINE_TABS: { id: OfflineTabId; code: string; label: string }[] = [
  { id: "auditor", code: "01", label: "Offline Auditor" },
  { id: "contractor", code: "02", label: "Contractor Payslip" },
  { id: "evidence", code: "03", label: "Evidence & Visibility" },
];

/**
 * Air-Gapped Offline Auditor Application (`/offline.html`).
 * Imports ZERO live network / Hinkal SDK modules; strictly protected by `Content-Security-Policy: connect-src 'none'`
 * in both HTTP `_headers` and HTML `<meta>` so viewing artifacts and manifests never leave the auditor's machine.
 */
export function OfflineApp() {
  const [activeTab, setActiveTab] = useState<OfflineTabId>("auditor");
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const selectByIndex = (nextIdx: number) => {
    const normalized = (nextIdx + OFFLINE_TABS.length) % OFFLINE_TABS.length;
    const tab = OFFLINE_TABS[normalized]!;
    setActiveTab(tab.id);
    const el = tabRefs.current[normalized];
    if (el) {
      el.focus();
      el.scrollIntoView?.({ block: "nearest", inline: "nearest" });
    }
  };

  const handleTabKeyDown = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    if (e.key === "ArrowRight") {
      e.preventDefault();
      selectByIndex(idx + 1);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      selectByIndex(idx - 1);
    } else if (e.key === "Home") {
      e.preventDefault();
      selectByIndex(0);
    } else if (e.key === "End") {
      e.preventDefault();
      selectByIndex(OFFLINE_TABS.length - 1);
    }
  };

  return (
    <>
      <header className="masthead">
        <div className="masthead-inner">
          <div className="masthead-top">
            <div className="brand-block">
              <span className="brand-eyebrow">Veilroll Air-Gapped Auditor · BNB Smart Chain Mainnet</span>
              <h1 className="brand-title">Veilroll Offline Auditor</h1>
              <p className="brand-subtitle" data-testid="offline-mode-subtitle">
                &ldquo;Verify what someone says without compromising their privacy.&rdquo; This audit page works offline:
                verify raw BSC receipts, BN254 Poseidon4 proofs, Fulcio/Rekor Sigstore attestations, and export a
                single-file auditor bundle under strict <span className="mono">connect-src &apos;none&apos;</span>.
              </p>
            </div>
            <div className="zero-network-strip" role="note" aria-label="Air-gapped offline boundary">
              <span className="zero-network-title" data-testid="offline-csp-badge">
                AIR-GAPPED MODE · CONNECT-SRC &apos;NONE&apos;
              </span>
              <span className="zero-network-sub">
                This audit page works offline with zero outbound requests. Need to execute live BSC payouts?{" "}
                <a href="/pay">Open Live Pay Console ↗</a>
              </span>
            </div>
          </div>

          <div className="masthead-nav-bar no-print">
            <div className="tablist-row" role="tablist" aria-label="Veilroll offline auditor modules">
              {OFFLINE_TABS.map((tab, idx) => {
                const selected = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    ref={(node) => {
                      tabRefs.current[idx] = node;
                    }}
                    id={`offline-tab-${tab.id}`}
                    type="button"
                    role="tab"
                    className="tab-btn"
                    aria-selected={selected}
                    tabIndex={selected ? 0 : -1}
                    onClick={() => setActiveTab(tab.id)}
                    onKeyDown={(e) => handleTabKeyDown(e, idx)}
                  >
                    <span className="tab-index">{tab.code}</span>
                    <span>{tab.label}</span>
                  </button>
                );
              })}
            </div>
            <div className="masthead-links" aria-label="Navigation links">
              <a className="masthead-ext-link" href="/">
                ← Main App
              </a>
              <a className="masthead-ext-link" href="/pay">
                Live Pay Console →
              </a>
              <a className="masthead-ext-link" href={REPO_URL} target="_blank" rel="noopener noreferrer">
                GitHub Repo ↗
              </a>
            </div>
          </div>
        </div>
      </header>

      <main className="workspace-main">
        <div
          role="tabpanel"
          aria-labelledby="offline-tab-auditor"
          hidden={activeTab !== "auditor"}
          tabIndex={activeTab === "auditor" ? 0 : undefined}
        >
          {activeTab === "auditor" && <AuditorWorkbench offlineOnly />}
        </div>

        <div
          role="tabpanel"
          aria-labelledby="offline-tab-contractor"
          hidden={activeTab !== "contractor"}
          tabIndex={activeTab === "contractor" ? 0 : undefined}
        >
          {activeTab === "contractor" && <ContractorProofPage />}
        </div>

        <div
          role="tabpanel"
          aria-labelledby="offline-tab-evidence"
          hidden={activeTab !== "evidence"}
          tabIndex={activeTab === "evidence" ? 0 : undefined}
        >
          {activeTab === "evidence" && <PublicEvidencePage />}
        </div>
      </main>

      <footer className="site-footer no-print">
        <div>
          Veilroll Offline Auditor · Strict <span className="mono">connect-src &apos;none&apos;</span> · Hinkal Pool{" "}
          <span className="mono">0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4</span>
        </div>
        <div>
          <a href="/">Main App</a> · <a href="/pay">Live Pay Console</a> ·{" "}
          <a href={REPO_URL} target="_blank" rel="noopener noreferrer">
            GitHub Repository
          </a>{" "}
          ·{" "}
          <a href={DEMO_VIDEO_URL} target="_blank" rel="noopener noreferrer">
            Demo Video ↗
          </a>
        </div>
      </footer>
    </>
  );
}
