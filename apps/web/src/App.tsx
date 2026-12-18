import { useRef, useState, type KeyboardEvent } from "react";
import { AuditorWorkbench } from "./components/AuditorWorkbench";
import { PayrollPlanner } from "./components/PayrollPlanner";
import { VisibilityExplorer } from "./components/VisibilityExplorer";
import { EvidenceAuditPage } from "./components/EvidenceAuditPage";

type TabId = "auditor" | "planner" | "visibility" | "evidence";

const TABS: { id: TabId; code: string; label: string }[] = [
  { id: "auditor", code: "01", label: "Offline Auditor Workbench" },
  { id: "planner", code: "02", label: "Payroll Planner & Dry-Run" },
  { id: "visibility", code: "03", label: "Visibility & Trust Boundary" },
  { id: "evidence", code: "04", label: "Evidence & Mutation Audit" },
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
              <span className="brand-eyebrow">BNB Smart Chain · Hinkal Shielded Pool · Selective Disclosure</span>
              <h1 className="brand-title">Veilroll</h1>
              <p className="brand-subtitle">
                Private contractor payroll with a zero-network auditor workbench: verify private stealth recipients by
                recomputing BN254 Poseidon commitments directly against BSC event logs.
              </p>
            </div>
            <div className="zero-network-strip" role="note" aria-label="Network isolation guarantee">
              <span className="zero-network-title">ZERO CALLS TO API.HINKAL.IO / ENCLAVE</span>
              <span className="zero-network-sub">
                Strict CSP (<span className="mono">connect-src &apos;none&apos;</span>). Read-only viewing key +
                dual-RPC Merkle root check.
              </span>
            </div>
          </div>

          <div className="masthead-nav-bar">
            <div className="tablist-row" role="tablist" aria-label="Veilroll workbench modules">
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
                href="https://github.com/boowenchen/veilroll"
                target="_blank"
                rel="noopener noreferrer"
                data-testid="repo-link-header"
              >
                GitHub Repo ↗
              </a>
              <a
                className="masthead-ext-link"
                href="https://youtu.be/StwZE6zUZnw"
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
          aria-labelledby="tab-planner"
          hidden={activeTab !== "planner"}
          tabIndex={activeTab === "planner" ? 0 : undefined}
        >
          {activeTab === "planner" && <PayrollPlanner />}
        </div>

        <div
          role="tabpanel"
          aria-labelledby="tab-visibility"
          hidden={activeTab !== "visibility"}
          tabIndex={activeTab === "visibility" ? 0 : undefined}
        >
          {activeTab === "visibility" && <VisibilityExplorer />}
        </div>

        <div
          role="tabpanel"
          aria-labelledby="tab-evidence"
          hidden={activeTab !== "evidence"}
          tabIndex={activeTab === "evidence" ? 0 : undefined}
        >
          {activeTab === "evidence" && <EvidenceAuditPage />}
        </div>
      </main>

      <footer className="site-footer">
        <div>
          Veilroll · Hinkal BSC Mainnet Contract{" "}
          <span className="mono">0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4</span>
        </div>
        <div>
          <a
            href="https://github.com/boowenchen/veilroll"
            target="_blank"
            rel="noopener noreferrer"
            data-testid="repo-link"
          >
            GitHub Repository
          </a>{" "}
          ·{" "}
          <a
            href="https://youtu.be/StwZE6zUZnw"
            target="_blank"
            rel="noopener noreferrer"
            data-testid="demo-video-link-footer"
          >
            Demo Video ↗
          </a>{" "}
          · Static client build · Zero third-party scripts or CDNs · MIT License
        </div>
      </footer>
    </>
  );
}
