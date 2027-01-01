import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { AuditorWorkbench, type AuditorDatasetMode } from "./components/AuditorWorkbench";
import { ContractorProofPage } from "./components/ContractorProofPage";
import { OverviewPage } from "./components/OverviewPage";
import { PayrollPlanner } from "./components/PayrollPlanner";
import { PublicEvidencePage } from "./components/PublicEvidencePage";
import { DEMO_VIDEO_URL, REPO_URL } from "./data/verifiedEvidence";
import type { CheatId } from "./lib/auditor";

export type TabId = "overview" | "payer" | "auditor" | "contractor" | "public";

const TABS: { id: TabId; code: string; label: string }[] = [
  { id: "overview", code: "01", label: "Overview" },
  { id: "payer", code: "02", label: "Pay (/pay)" },
  { id: "auditor", code: "03", label: "Auditor" },
  { id: "contractor", code: "04", label: "Contractor" },
  { id: "public", code: "05", label: "Evidence" },
];

function resolveInitialTab(propTab?: TabId): TabId {
  if (propTab) return propTab;
  if (typeof document !== "undefined" && document.body?.dataset?.veilrollEntry === "pay") {
    return "payer";
  }
  if (typeof window !== "undefined") {
    const hash = window.location.hash || "";
    const search = window.location.search || "";
    if (hash.includes("invoice=") || search.includes("invoice=")) return "payer";
    const p = window.location.pathname.toLowerCase();
    if (p === "/pay" || p.startsWith("/pay/")) return "payer";
    if (p === "/audit" || p.startsWith("/audit/")) return "auditor";
    if (p === "/contractor" || p.startsWith("/contractor/")) return "contractor";
    if (p === "/evidence" || p.startsWith("/evidence/")) return "public";
  }
  return "overview";
}

export function App({ initialTab }: { initialTab?: TabId } = {}) {
  const [activeTab, setActiveTab] = useState<TabId>(() => resolveInitialTab(initialTab));
  const [auditorDataset, setAuditorDataset] = useState<AuditorDatasetMode>("browser_shielded_bundle");
  const [auditorCheat, setAuditorCheat] = useState<CheatId>("none");
  const [invoiceFocusTrigger, setInvoiceFocusTrigger] = useState(0);
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onPopOrHash = () => setActiveTab(resolveInitialTab());
    window.addEventListener("popstate", onPopOrHash);
    window.addEventListener("hashchange", onPopOrHash);
    return () => {
      window.removeEventListener("popstate", onPopOrHash);
      window.removeEventListener("hashchange", onPopOrHash);
    };
  }, []);

  const selectTab = (next: TabId) => {
    setActiveTab(next);
  };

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

  const openInvoiceRequest = () => {
    setActiveTab("payer");
    setInvoiceFocusTrigger((n) => n + 1);
  };

  const openTamperLab = () => {
    setAuditorDataset("browser_shielded_bundle");
    setAuditorCheat("missing_payout");
    setActiveTab("auditor");
  };

  const openScopeDInAuditor = () => {
    setAuditorDataset("browser_shielded_bundle");
    setAuditorCheat("none");
    setActiveTab("auditor");
  };

  const openPrivateRoutingInAuditor = () => {
    setAuditorDataset("batch_pr_bundle");
    setAuditorCheat("none");
    setActiveTab("auditor");
  };

  return (
    <>
      <header className="masthead">
        <div className="masthead-inner">
          <div className="masthead-top">
            <div className="brand-block">
              <span className="brand-eyebrow">BNB Smart Chain Mainnet (Chain 56) · Powered by Hinkal</span>
              <h1 className="brand-title">Veilroll</h1>
              <p className="brand-subtitle">
                Institutional private contractor payroll on BNB Chain with verifiable bookkeeping.
              </p>
            </div>
            <div className="partner-status-strip" role="note" aria-label="Mainnet deployment and offline auditor boundary">
              <span className="partner-status-title">4 PAYMENT PATHS LIVE · 17 BSC MAINNET TXS</span>
              <span className="partner-status-sub">
                Live <span className="mono">@hinkal/common</span> in <a href="/pay">/pay</a> (lazy-loaded) · Air-gapped{" "}
                <span className="mono">connect-src &apos;none&apos;</span> audit at{" "}
                <a href="/offline.html" data-testid="header-offline-link">
                  /offline.html ↗
                </a>
              </span>
            </div>
          </div>

          <div className="masthead-nav-bar no-print">
            <div className="tablist-row" role="tablist" aria-label="Veilroll modules">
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
                    onClick={() => selectTab(tab.id)}
                    onKeyDown={(e) => handleTabKeyDown(e, idx)}
                  >
                    <span className="tab-index">{tab.code}</span>
                    <span>{tab.label}</span>
                  </button>
                );
              })}
            </div>
            <div className="masthead-links" aria-label="Project links">
              <a className="masthead-ext-link" href="/offline.html" data-testid="offline-link-header">
                Offline Auditor ↗
              </a>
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
          aria-labelledby="tab-overview"
          hidden={activeTab !== "overview"}
          tabIndex={activeTab === "overview" ? 0 : undefined}
        >
          {activeTab === "overview" && (
            <OverviewPage
              onOpenPay={() => selectTab("payer")}
              onOpenInvoiceRequest={openInvoiceRequest}
              onOpenTamperLab={openTamperLab}
              onOpenAuditorScopeD={openScopeDInAuditor}
              onOpenAuditorPr={openPrivateRoutingInAuditor}
              onOpenContractor={() => selectTab("contractor")}
            />
          )}
        </div>

        <div
          role="tabpanel"
          aria-labelledby="tab-payer"
          hidden={activeTab !== "payer"}
          tabIndex={activeTab === "payer" ? 0 : undefined}
        >
          {activeTab === "payer" && <PayrollPlanner invoiceFocusTrigger={invoiceFocusTrigger} />}
        </div>

        <div
          role="tabpanel"
          aria-labelledby="tab-auditor"
          hidden={activeTab !== "auditor"}
          tabIndex={activeTab === "auditor" ? 0 : undefined}
        >
          {activeTab === "auditor" && (
            <AuditorWorkbench
              datasetMode={auditorDataset}
              onDatasetModeChange={setAuditorDataset}
              activeCheat={auditorCheat}
              onActiveCheatChange={setAuditorCheat}
              onVerifyLiveEnclave={async (offlineSigstore) => {
                const { fetchAndVerifyLiveEnclaveAttestation } = await import("./lib/liveEnclaveClient");
                return fetchAndVerifyLiveEnclaveAttestation(offlineSigstore);
              }}
            />
          )}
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
          aria-labelledby="tab-public"
          hidden={activeTab !== "public"}
          tabIndex={activeTab === "public" ? 0 : undefined}
        >
          {activeTab === "public" && <PublicEvidencePage />}
        </div>
      </main>

      <footer className="site-footer no-print">
        <div>
          Veilroll · Powered by Hinkal BSC Mainnet Pool{" "}
          <span className="mono">0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4</span>
        </div>
        <div>
          <a href="/pay">Live Pay (/pay)</a> · <a href="/offline.html">Air-Gapped Auditor (/offline.html)</a> ·{" "}
          <a href={REPO_URL} target="_blank" rel="noopener noreferrer" data-testid="repo-link">
            GitHub Repository
          </a>{" "}
          ·{" "}
          <a href={DEMO_VIDEO_URL} target="_blank" rel="noopener noreferrer" data-testid="demo-video-link-footer">
            Demo Video ↗
          </a>{" "}
          · Zero backend servers · MIT License
        </div>
      </footer>
    </>
  );
}
