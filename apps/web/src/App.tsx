import { useRef, useState, type KeyboardEvent } from "react";
import { AuditorWorkbench } from "./components/AuditorWorkbench";
import { ContractorProofPage } from "./components/ContractorProofPage";
import { PayrollPlanner } from "./components/PayrollPlanner";
import { PublicEvidencePage } from "./components/PublicEvidencePage";
import { DEMO_VIDEO_URL, REPO_URL } from "./data/verifiedEvidence";

type TabId = "auditor" | "contractor" | "payer" | "public";

const TABS: { id: TabId; code: string; label: string }[] = [
  { id: "auditor", code: "01", label: "Auditor" },
  { id: "contractor", code: "02", label: "Contractor" },
  { id: "payer", code: "03", label: "Payer" },
  { id: "public", code: "04", label: "Public & Evidence" },
];

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>("auditor");
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const selectByIndex = (nextIdx: number) => {
    const normalized = (nextIdx + TABS.length) % TABS.length;
    const tab = TABS[normalized]!;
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
      selectByIndex(TABS.length - 1);
    }
  };

  return (
    <>
      <header className="masthead">
        <div className="masthead-inner">
          <div className="masthead-top">
            <div className="brand-block">
              <span className="brand-eyebrow">BNB Smart Chain Mainnet (Chain 56) · Hinkal Shielded Pool · Selective Disclosure</span>
              <h1 className="brand-title">Veilroll</h1>
              <p className="brand-subtitle">
                Pay contractors privately on BSC Mainnet without exposing salaries or vendor lists — and verify every wei
                offline against raw BSC receipts, pinned Sigstore enclave attestations, and 2026-07 double-spend invariants.
              </p>
            </div>
            <div className="zero-network-strip" role="note" aria-label="Network isolation guarantee">
              <span className="zero-network-title">ZERO CALLS TO API.HINKAL.IO / ENCLAVE</span>
              <span className="zero-network-sub">
                Strict CSP (<span className="mono">connect-src &apos;none&apos;</span>). Single{" "}
                <span className="mono">@veilroll/core</span> engine · 4/4 Hinkal patterns LIVE (6 mainnet txs) · 1,363-leaf BSC root verified.
              </span>
            </div>
          </div>

          <div className="masthead-nav-bar no-print">
            <div className="tablist-row" role="tablist" aria-label="Veilroll role-based modules">
              {TABS.map((tab, idx) => {
                const selected = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    ref={(node) => {
                      tabRefs.current[idx] = node;
                    }}
                    id={`tab-${tab.id}`}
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
            <div className="masthead-links" aria-label="Project links">
              <a
                className="masthead-ext-link"
                href={REPO_URL}
                target="_blank"
                rel="noopener noreferrer"
                data-testid="repo-link-header"
              >
                GitHub Repo ↗
              </a>
              <a
                className="masthead-ext-link"
                href={DEMO_VIDEO_URL}
                target="_blank"
                rel="noopener noreferrer"
                data-testid="demo-video-link-header"
              >
                Demo Video ↗
              </a>
            </div>
          </div>
        </div>
      </header>

      <main className="workspace-main">
        <div
          role="tabpanel"
          aria-labelledby="tab-auditor"
          hidden={activeTab !== "auditor"}
          tabIndex={activeTab === "auditor" ? 0 : undefined}
        >
          {activeTab === "auditor" && <AuditorWorkbench />}
        </div>

        <div
          role="tabpanel"
          aria-labelledby="tab-contractor"
          hidden={activeTab !== "contractor"}
          tabIndex={activeTab === "contractor" ? 0 : undefined}
        >
          {activeTab === "contractor" && <ContractorProofPage />}
        </div>

        <div
          role="tabpanel"
          aria-labelledby="tab-payer"
          hidden={activeTab !== "payer"}
          tabIndex={activeTab === "payer" ? 0 : undefined}
        >
          {activeTab === "payer" && <PayrollPlanner />}
        </div>

        <div
          role="tabpanel"
          aria-labelledby="tab-public"
          hidden={activeTab !== "public"}
          tabIndex={activeTab === "public" ? 0 : undefined}
        >
          {activeTab === "public" && <PublicEvidencePage />}
        </div>
      </main>

      <footer className="site-footer no-print">
        <div>
          Veilroll · Hinkal BSC Mainnet Contract{" "}
          <span className="mono">0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4</span>
        </div>
        <div>
          <a href={REPO_URL} target="_blank" rel="noopener noreferrer" data-testid="repo-link">
            GitHub Repository
          </a>{" "}
          ·{" "}
          <a href={DEMO_VIDEO_URL} target="_blank" rel="noopener noreferrer" data-testid="demo-video-link-footer">
            Demo Video ↗
          </a>{" "}
          · Static client build · Zero third-party scripts or CDNs · MIT License
        </div>
      </footer>
    </>
  );
}
