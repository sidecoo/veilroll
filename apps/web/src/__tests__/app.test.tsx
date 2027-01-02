import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { Wallet } from "ethers";
import { App } from "../App";
import { OfflineApp } from "../OfflineApp";
import {
  BATCH_PRIVATE_ROUTING_CSV,
  DEFAULT_PAYROLL_CSV,
  DEFAULT_PR_BATCH_1_TO_3_CSV,
  PRIVATE_ADDR_1,
  applyMainnetBundleCheat,
  computePoseidonMerkleRoot,
  sha256Hex,
  verifyAuditBundle,
  type CheatId,
} from "../lib/auditor";
import {
  HINKAL_TREE_OFFSET,
  clearSavedPendingSchedule,
  decodeHinkalLeafCount,
  executeLiveHinkalPayout,
  loadSavedPendingSchedule,
  resumeLivePrivateRoutingCheck,
  validateLiveLinesForMode,
} from "../lib/hinkalBrowserClient";
import { OverviewPage } from "../components/OverviewPage";
import {
  HINKAL_TREE_OFFSET as LIVE_VERIFY_TREE_OFFSET,
  SEL_GET_ROOT_HASH,
  SEL_M_INDEX,
  evaluateFetchedLatestPayroll,
  fetchLatestPayrollLiveReceipts,
} from "../lib/liveVerifyPayroll";
import { fetchAndVerifyLiveEnclaveAttestation } from "../lib/liveEnclaveClient";
import {
  appendInvoiceToManifestCsv,
  buildContractorInvoiceLink,
  parseContractorInvoiceLink,
} from "../lib/invoiceLink";
import { buildStandaloneQrSvgDocument, encodeQrCode } from "../lib/localQrSvg";
import {
  buildSelfContainedOfflineReportHtml,
  buildVerifiedAuditProofPackage,
} from "../lib/offlineAuditExport";
import {
  MIN_VALID_TX_COMPLETION_TIME_SEC,
  OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT,
  TOPIC_TRANSFER,
  HINKAL_BSC,
  verifyEnclaveAttestation,
} from "@veilroll/core/src/index.js";
import { MAINNET_AUDIT_BUNDLE_2026_12_18 } from "../data/mainnetProofBundle";
import { MAINNET_BROWSER_SHIELDED_BUNDLE_2027_01_01 } from "../data/mainnetBrowserShieldedBundle";
import { MAINNET_BATCH_PRIVATE_ROUTING_BUNDLE_2026_12_31 } from "../data/mainnetBatchPrivateRoutingBundle";
import { MAINNET_PRIVATE_ROUTING_BUNDLE_2026_12_24 } from "../data/mainnetPrivateRoutingBundle";
import {
  BN254_FIELD_PRIME,
  ManifestError,
  USDT_BSC,
  buildManifestRoot,
  parseAmount,
  parseManifestCsv,
  parsePrivateAddress,
} from "../lib/manifest";
import { DEFAULT_PLANNER_SETTINGS, evaluatePayrollPlan } from "../lib/planner";
import {
  EVIDENCE_ITEMS,
  MERKLE_ROOT_PROOF,
  STRYKER_MUTATION_AUDIT,
  VISIBILITY_DATA,
} from "../data/verifiedEvidence";

const WEB_ROOT = path.resolve(__dirname, "../..");
const REPO_ROOT = path.resolve(WEB_ROOT, "../..");

const fetchCalls: string[] = [];
const originalFetch = globalThis.fetch;

beforeAll(() => {
  globalThis.fetch = vi.fn(async (url: unknown) => {
    fetchCalls.push(String(url));
    throw new Error("Unexpected outbound network call in default offline test flow");
  }) as unknown as typeof fetch;
});

afterAll(() => {
  globalThis.fetch = originalFetch;
});

describe("Real BSC Mainnet Bundles (12/18 Payroll + 12/24 Private Routing) & Tamper Lab", () => {
  it("verifies authentic 2026-12-18 BSC mainnet 4-tx bundle with Tier 1 Poseidon4 + Tier 3 team attestation", () => {
    expect(sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const res = verifyAuditBundle(MAINNET_AUDIT_BUNDLE_2026_12_18, "built-in-mainnet-proof");
    expect(res.tier1BrowserCrypto.ok).toBe(true);
    expect(res.tier1BrowserCrypto.envelopeOk).toBe(true);
    expect(res.tier1BrowserCrypto.lines).toHaveLength(2);
    expect(res.tier1BrowserCrypto.lines.every((l) => l.verifiedInRawReceipt)).toBe(true);
    expect(res.tier1BrowserCrypto.lines[0]!.poseidonCheck?.matched).toBe(true);
    expect(res.tier2ChainAnchors.anchors).toHaveLength(4);
    expect(res.tier2ChainAnchors.problems).toEqual([]);
    expect(res.tier3ViewingKeyBoundary.status).toBe("ATTESTED_BY_CLI_AUDITOR");
    expect(res.tier3ViewingKeyBoundary.rootCheckOk).toBe(true);
    expect(res.tier3ViewingKeyBoundary.rootCheckBlock).toBe(140237525);
    expect(res.tier3ViewingKeyBoundary.cliWarnings).toEqual([]);
  });

  it("verifies authentic 2027-01-01 Scope D /pay Browser Mode A 1->3 bundle (default Auditor preset) with 3/3 stealth Poseidon4 commitments, unified 1,586-leaf root check, and all 6 tamper attacks failing closed", () => {
    const res = verifyAuditBundle(MAINNET_BROWSER_SHIELDED_BUNDLE_2027_01_01, "built-in-mainnet-proof");
    expect(res.tier1BrowserCrypto.ok).toBe(true);
    expect(res.tier1BrowserCrypto.envelopeOk).toBe(true);
    expect(res.tier1BrowserCrypto.lines).toHaveLength(3);
    expect(res.tier1BrowserCrypto.lines.every((l) => l.verifiedInRawReceipt)).toBe(true);
    const uniqueCommits = new Set(res.tier1BrowserCrypto.lines.map((l) => l.poseidonCheck?.receiptCommitment));
    expect(uniqueCommits.size).toBe(3);
    expect(res.tier1BrowserCrypto.lines.every((l) => l.poseidonCheck?.matched)).toBe(true);
    expect(res.tier1BrowserCrypto.observedTotals[0]!.refundsToPayer).toBe(0n);
    expect(res.tier2ChainAnchors.anchors).toHaveLength(4);
    expect(res.tier3ViewingKeyBoundary.status).toBe("ATTESTED_BY_CLI_AUDITOR");
    expect(res.tier3ViewingKeyBoundary.rootCheckOk).toBe(true);
    expect(res.tier3ViewingKeyBoundary.rootCheckBlock).toBe(142_767_641);
    expect(res.tier3ViewingKeyBoundary.cliWarnings).toEqual([]);

    // All 6 real-mainnet tamper attacks on Scope D must fail closed
    const scopeDCheats: { id: CheatId; tier: "tier1" | "tier3" }[] = [
      { id: "missing_payout", tier: "tier1" },
      { id: "tampered_amount", tier: "tier1" },
      { id: "swapped_private_recipient", tier: "tier1" },
      { id: "unlisted_outflow", tier: "tier1" },
      { id: "forged_attestation", tier: "tier3" },
      { id: "legacy_note_double_spend", tier: "tier1" },
    ];
    for (const tc of scopeDCheats) {
      const mutated = applyMainnetBundleCheat(MAINNET_BROWSER_SHIELDED_BUNDLE_2027_01_01, tc.id);
      const r = verifyAuditBundle(mutated, "third-party-imported");
      if (tc.tier === "tier1") {
        expect(r.tier1BrowserCrypto.ok, tc.id).toBe(false);
        expect(r.tier1BrowserCrypto.problems.length, tc.id).toBeGreaterThan(0);
      } else {
        expect(r.tier3ViewingKeyBoundary.status, tc.id).toBe("ATTESTATION_INVALID");
        expect(r.tier3ViewingKeyBoundary.rootCheckOk, tc.id).toBeNull();
      }
    }
  });

  it("verifies authentic 2026-12-31 Scope C 1->3 Batch PR bundle with 3/3 distinct Poseidon4 commitments and unified 1,586-leaf root check", () => {
    const res = verifyAuditBundle(MAINNET_BATCH_PRIVATE_ROUTING_BUNDLE_2026_12_31, "built-in-mainnet-proof");
    expect(res.tier1BrowserCrypto.ok).toBe(true);
    expect(res.tier1BrowserCrypto.envelopeOk).toBe(true);
    expect(res.tier1BrowserCrypto.lines).toHaveLength(3);
    expect(res.tier1BrowserCrypto.lines.every((l) => l.verifiedInRawReceipt)).toBe(true);
    const uniqueCommits = new Set(res.tier1BrowserCrypto.lines.map((l) => l.onChainDepositCheck?.receiptCommitment));
    expect(uniqueCommits.size).toBe(3);
    expect(res.tier1BrowserCrypto.observedTotals[0]!.unexplainedResidual).toBe(0n);
    expect(res.tier2ChainAnchors.anchors).toHaveLength(4);
    expect(res.tier3ViewingKeyBoundary.status).toBe("ATTESTED_BY_CLI_AUDITOR");
    expect(res.tier3ViewingKeyBoundary.rootCheckOk).toBe(true);
    expect(res.tier3ViewingKeyBoundary.rootCheckBlock).toBe(142_767_641);
    expect(res.tier3ViewingKeyBoundary.cliWarnings).toEqual([]);

    // 1-wei tamper on PRB-01 MUST fail Tier 1 immediately
    const tampered1Wei = applyMainnetBundleCheat(MAINNET_BATCH_PRIVATE_ROUTING_BUNDLE_2026_12_31, "tampered_amount");
    const tamperedRes = verifyAuditBundle(tampered1Wei, "third-party-imported");
    expect(tamperedRes.tier1BrowserCrypto.ok).toBe(false);
    expect(tamperedRes.tier1BrowserCrypto.problems.join(" ")).toMatch(/AMOUNT_MISMATCH|root/);
  });

  it("verifies authentic 2026-12-24 Private Routing PR-01 2-tx bundle with DepositOnChainUtxos Poseidon4 1/1 match and unified 1,586-leaf root check", () => {
    const res = verifyAuditBundle(MAINNET_PRIVATE_ROUTING_BUNDLE_2026_12_24, "built-in-mainnet-proof");
    expect(res.tier1BrowserCrypto.ok).toBe(true);
    expect(res.tier1BrowserCrypto.lines).toHaveLength(1);
    expect(res.tier1BrowserCrypto.lines[0]!.lineId).toBe("PR-01");
    expect(res.tier1BrowserCrypto.lines[0]!.onChainDepositCheck?.matched).toBe(true);
    expect(res.tier1BrowserCrypto.lines[0]!.onChainDepositCheck?.receiptCommitment).toBe(
      "0x27c0014081811e7e47b6ed3d153fa4e583538ed7d27ccc37a9cf927f96daac01",
    );
    expect(res.tier1BrowserCrypto.observedTotals[0]!.unexplainedResidual).toBe(0n);
    expect(res.tier2ChainAnchors.anchors).toHaveLength(2);
    expect(res.tier3ViewingKeyBoundary.status).toBe("ATTESTED_BY_CLI_AUDITOR");
    expect(res.tier3ViewingKeyBoundary.rootCheckOk).toBe(true);
    expect(res.tier3ViewingKeyBoundary.rootCheckBlock).toBe(142_767_641);
    expect(res.tier3ViewingKeyBoundary.cliWarnings).toEqual([]);

    // Stripping PR-01 withdrawal Transfer log must fail Tier 1
    const tampered = applyMainnetBundleCheat(MAINNET_PRIVATE_ROUTING_BUNDLE_2026_12_24, "missing_payout");
    expect(verifyAuditBundle(tampered, "third-party-imported").tier1BrowserCrypto.ok).toBe(false);
  });

  const cheatCases: { id: CheatId; tier: "tier1" | "tier3" }[] = [
    { id: "missing_payout", tier: "tier1" },
    { id: "tampered_amount", tier: "tier1" },
    { id: "swapped_private_recipient", tier: "tier1" },
    { id: "unlisted_outflow", tier: "tier1" },
    { id: "forged_attestation", tier: "tier3" },
    { id: "legacy_note_double_spend", tier: "tier1" },
  ];

  for (const tc of cheatCases) {
    it(`real-mainnet tamper [${tc.id}] strictly fails ${tc.tier} verification`, () => {
      const mutated = applyMainnetBundleCheat(MAINNET_AUDIT_BUNDLE_2026_12_18, tc.id);
      const res = verifyAuditBundle(mutated, "third-party-imported");
      if (tc.tier === "tier1") {
        expect(res.tier1BrowserCrypto.ok).toBe(false);
        expect(res.tier1BrowserCrypto.problems.length).toBeGreaterThan(0);
      } else {
        expect(res.tier3ViewingKeyBoundary.status).toBe("ATTESTATION_INVALID");
        expect(res.tier3ViewingKeyBoundary.rootCheckOk).toBeNull();
        expect(res.tier3ViewingKeyBoundary.rootCheckBlock).toBeNull();
      }
    });
  }

  it("rejects tampered blockHeader in Tier 2 and fails overall Tier 1 verdict", () => {
    const mutated = structuredClone(MAINNET_AUDIT_BUNDLE_2026_12_18);
    mutated.rpcRecords[0]!.blockHeader.hash = "0xbad";
    const res = verifyAuditBundle(mutated, "third-party-imported");
    expect(res.tier2ChainAnchors.problems.length).toBeGreaterThan(0);
    expect(res.tier1BrowserCrypto.ok).toBe(false);
  });
});

describe("Merkle Root Evidence & Poseidon Tree Alignment", () => {
  it("computes Poseidon dynamic-height Merkle roots deterministically", () => {
    const r1 = computePoseidonMerkleRoot([5n, 6n, 7n]);
    const r2 = computePoseidonMerkleRoot([5n, 6n, 8n]);
    expect(r1).not.toBe(r2);
    expect(computePoseidonMerkleRoot([5n])).toBe(5n);
  });

  it("aligns unified 1,586-leaf BSC mainnet Merkle root (padded 64 hex) across both public RPC endpoints covering Scopes A-D", () => {
    expect(MERKLE_ROOT_PROOF.totalLeaves).toBe(1586);
    expect(MERKLE_ROOT_PROOF.blockNumber).toBe(142_767_641);
    expect(MERKLE_ROOT_PROOF.computedRoot).toMatch(/^0x[0-9a-f]{64}$/);
    expect(MERKLE_ROOT_PROOF.computedRoot).toBe(
      "0x07eaa17ac441afbf32d96525ee1022675a0fcb4154467b12ebcff7275feba179",
    );
    expect(MERKLE_ROOT_PROOF.scopeLeafIndices.scopeA_L001).toBe(1348);
    expect(MERKLE_ROOT_PROOF.scopeLeafIndices.scopeB_PR01).toBe(1466);
    expect(MERKLE_ROOT_PROOF.scopeLeafIndices.scopeC_BatchLegs).toEqual([1556, 1557, 1558]);
    expect(MERKLE_ROOT_PROOF.scopeLeafIndices.scopeD_BrowserModeA).toEqual([1576, 1578, 1580, 1582]);
    expect(MERKLE_ROOT_PROOF.earlier1363Snapshot.root).toBe(
      "0x0927888b767711fe268bdbbdb0e824477f56f3d4517b53bc101c436f24f82232",
    );
    expect(MERKLE_ROOT_PROOF.earlier1339Snapshot.root).toMatch(/^0x[0-9a-f]{64}$/);
    expect(MERKLE_ROOT_PROOF.endpoints).toHaveLength(2);
    for (const ep of MERKLE_ROOT_PROOF.endpoints) {
      expect(ep.onChainRoot).toBe(MERKLE_ROOT_PROOF.computedRoot);
      expect(ep.mIndexLeaves).toBe(1586);
      expect(ep.match).toBe(true);
    }
    expect(MERKLE_ROOT_PROOF.pinnedSnapshot1337.leaves).toBe(1337);
    expect(MERKLE_ROOT_PROOF.pinnedSnapshot1337.root).toBe(
      "0x01a72a7ec7d1d36e619289ec665080e9c6ccb3da3327d0c403ae9d0becafa791",
    );
  });
});

describe("Payroll Planner Guardrails & Crash Recovery", () => {
  it("blocks when unspent UTXOs exceed 6 or journal-backed total cap is exceeded", () => {
    const okPlan = evaluatePayrollPlan(DEFAULT_PAYROLL_CSV, DEFAULT_PLANNER_SETTINGS, "clean");
    expect(okPlan.ok).toBe(true);

    const utxoBlocked = evaluatePayrollPlan(
      DEFAULT_PAYROLL_CSV,
      { ...DEFAULT_PLANNER_SETTINGS, unspentUtxoCount: 8 },
      "clean",
    );
    expect(utxoBlocked.ok).toBe(false);
    expect(utxoBlocked.utxoGuardTriggered).toBe(true);

    const capBlocked = evaluatePayrollPlan(
      DEFAULT_PAYROLL_CSV,
      { ...DEFAULT_PLANNER_SETTINGS, priorJournalCommittedUsdt: "1500" },
      "clean",
    );
    expect(capBlocked.ok).toBe(false);
    expect(capBlocked.journalCapTriggered).toBe(true);
  });

  it("enforces no-auto-resend across crash recovery scenarios", () => {
    const c1 = evaluatePayrollPlan(DEFAULT_PAYROLL_CSV, DEFAULT_PLANNER_SETTINGS, "crash_before_send");
    expect(c1.recoveryState.state).toBe("unknown");
    expect(c1.recoveryState.autoResendAllowed).toBe(false);

    const c2 = evaluatePayrollPlan(DEFAULT_PAYROLL_CSV, DEFAULT_PLANNER_SETTINGS, "crash_after_send_landed");
    expect(c2.recoveryState.state).toBe("recovered");
    expect(c2.recoveryState.autoResendAllowed).toBe(false);
  });
});

describe("v6 Executive Overview, Dual-Boundary Pay Console, Offline App & 5-Tab Workflows", () => {
  it("renders Executive Overview first with 3-perspective switcher, zero hostile banner, and full 5-tab navigation with zero initial HTTP calls", () => {
    render(<App />);

    // Default landing is Overview with partner-friendly messaging (no ZERO CALLS TO API.HINKAL.IO hostile header)
    expect(screen.getByTestId("overview-page")).toBeInTheDocument();
    expect(screen.getByText(/Private payouts powered by Hinkal\. Books your accountant can verify\./i)).toBeInTheDocument();
    expect(screen.queryByText(/ZERO CALLS TO API\.HINKAL\.IO/i)).not.toBeInTheDocument();
    expect(screen.getByTestId("cta-run-payroll")).toBeInTheDocument();
    expect(screen.getByTestId("cta-fake-books")).toBeInTheDocument();

    // Empirical 96 batches / 992 recipients pain metric shown on Overview
    expect(screen.getByText("96")).toBeInTheDocument();
    expect(screen.getByText("992")).toBeInTheDocument();

    // 3-perspective switcher on real mainnet payroll
    expect(screen.getByTestId("perspective-badge")).toHaveTextContent(/NO DIRECT TRANSFER LINK/i);
    fireEvent.click(screen.getByTestId("perspective-contractor"));
    expect(screen.getByTestId("perspective-badge")).toHaveTextContent(/OWN PAYSLIP ONLY/i);
    fireEvent.click(screen.getByTestId("perspective-accountant"));
    expect(screen.getByTestId("perspective-badge")).toHaveTextContent(/0 WEI CONSERVATION DELTA/i);

    // 4 Hinkal payment paths strip covering all 17 real mainnet txs
    expect(screen.getByTestId("hero-live-patterns-badge")).toHaveTextContent(/4 PAYMENT PATHS LIVE · 17 MAINNET TXS/i);
    const prCard = screen.getByTestId("hinkal-pattern-public-to-public");
    expect(prCard.innerHTML).toContain("0x53b834964821193b9f96e063734d986c8b270790ad4b0273e6c598f68065a28f");
    expect(prCard.innerHTML).toContain("0x5cdbbe5dd5220e93a822c34b3dae8e0b9f7fb47d751a68ea2f157feab11c609c");
    expect(prCard.innerHTML).toContain("0x21c6f856b9a38a942afda93b581a255896d77fdcdb2ba6c53d0d0502be1fdf4f");

    // Click "Try to Fake the Books" -> jumps straight into Auditor Tamper Lab with Missing Payout active!
    fireEvent.click(screen.getByTestId("cta-fake-books"));
    expect(screen.getByTestId("tier1-status")).toHaveTextContent(/FAILED/i);
    fireEvent.click(screen.getByTestId("cheat-none"));
    expect(screen.getByTestId("tier1-status")).toHaveTextContent(/BROWSER CRYPTO VERIFIED/i);
    expect(screen.getByTestId("tier2-status")).toHaveTextContent(/4 SELF-REPORTED RPC ANCHORS/i);
    expect(screen.getByTestId("tier3-status")).toHaveTextContent(/ATTESTED_BY_CLI_AUDITOR/i);

    // Switch Auditor dataset to 2026-12-24 Private Routing PR-01 (2 Txs)
    fireEvent.click(screen.getByTestId("mode-private-routing-bundle"));
    expect(screen.getByTestId("tier1-status")).toHaveTextContent(/BROWSER CRYPTO VERIFIED/i);
    expect(screen.getByTestId("tier2-status")).toHaveTextContent(/2 SELF-REPORTED RPC ANCHORS/i);
    expect(screen.getByTestId("pr-onchain-poseidon-box")).toHaveTextContent(/1\/1 MATCH/i);

    // Switch back to 12/18 bundle & test Attack #6 Legacy-Note Double-Spend + Enclave 2026-12-30 snapshot
    fireEvent.click(screen.getByTestId("mode-mainnet-bundle"));
    fireEvent.click(screen.getByTestId("cheat-legacy_note_double_spend"));
    expect(screen.getByTestId("tier1-double-spend-status")).toHaveTextContent(/INTERCEPTED/i);
    expect(screen.getByTestId("legacy-double-spend-proof")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("cheat-none"));

    expect(screen.getByTestId("enclave-attestation-status")).toHaveTextContent(/SIGSTORE VERIFIED/i);
    expect(screen.getByTestId("verify-live-enclave-btn")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("enclave-mode-tamper-sig"));
    expect(screen.getByTestId("enclave-attestation-status")).toHaveTextContent(/ATTESTATION FAILED/i);
    fireEvent.click(screen.getByTestId("enclave-mode-official"));
    expect(screen.getByTestId("enclave-attestation-status")).toHaveTextContent(/SIGSTORE VERIFIED/i);

    // Tab 04: Contractor
    fireEvent.click(screen.getByRole("tab", { name: /Contractor/i }));
    expect(screen.getByTestId("slip-verdict")).toHaveTextContent(/EMPLOYER BOUND/i);
    expect(screen.getByTestId("delegation-verdict")).toHaveTextContent(/CORPORATE CHAIN VERIFIED/i);
    fireEvent.click(screen.getByTestId("delegation-mode-reuse"));
    expect(screen.getByTestId("delegation-verdict")).toHaveTextContent(/DELEGATION REJECTED/i);
    fireEvent.click(screen.getByTestId("delegation-mode-valid"));
    fireEvent.click(screen.getByTestId("slip-preset-v2"));
    expect(screen.getByTestId("slip-verdict")).toHaveTextContent(/EMPLOYER BOUND/i);

    // Tab 02: Pay (/pay) — Clean runnable 1->3 default (no guard block on load!), plus mixed-manifest guard & splitter
    fireEvent.click(screen.getByRole("tab", { name: /Pay/i }));
    expect(screen.getByTestId("live-pay-console")).toBeInTheDocument();
    // Default /pay template is a clean, immediately runnable 1->3 Private Routing batch with ZERO guard block on load
    expect(screen.queryByTestId("live-mode-compat-warning")).not.toBeInTheDocument();
    expect(screen.getByTestId("execute-live-hinkal-btn")).not.toBeDisabled();
    // Switching to 4-line mixed payroll in private_routing mode surfaces explicit guard and disables execution
    fireEvent.click(screen.getByTestId("load-mixed-payroll-preset"));
    expect(screen.getByTestId("live-mode-compat-warning")).toHaveTextContent(/PAY-01, PAY-02/);
    expect(screen.getByTestId("execute-live-hinkal-btn")).toBeDisabled();
    expect(screen.getByTestId("mainnet-proof-completed-banner")).toHaveTextContent(/COMPLETED_AND_RECONCILED/i);
    fireEvent.click(screen.getByTestId("load-non-round-salaries"));
    expect(screen.getByTestId("splitter-inversion-badge")).toHaveTextContent(/100% → 0%/);
    fireEvent.click(screen.getByTestId("compile-split-manifest-btn"));
    expect(screen.getByTestId("split-compiled-notice")).toHaveTextContent(/parent:<lineId>/i);
    expect((screen.getByTestId("payroll-csv-textarea") as HTMLTextAreaElement).value).toContain("[parent:PAY-01]");
    fireEvent.click(screen.getByTestId("firewall-audit-own-demo"));
    expect(screen.getByTestId("firewall-high-count")).toHaveTextContent(/HIGH: [45]/);
    fireEvent.click(screen.getByTestId("trigger-utxo-guard"));
    expect(screen.getByTestId("planner-status")).toHaveTextContent("BLOCKED BY GUARDRAIL");
    fireEvent.click(screen.getByTestId("crash-crash_before_send"));
    expect(screen.getByTestId("recovery-state-badge")).toHaveTextContent("STATE: UNKNOWN");

    // Tab 05: Evidence
    fireEvent.click(screen.getByRole("tab", { name: /Evidence/i }));
    expect(screen.getByTestId("visibility-matrix")).toBeInTheDocument();
    expect(screen.getByTestId("mutation-score-badge")).toHaveTextContent("STRYKER 94.86%");
    expect(screen.getByTestId("evidence-count")).toHaveTextContent(String(EVIDENCE_ITEMS.length));
    expect(screen.getByTestId("backend-test-summary")).toHaveTextContent(/264 passed · 0 failed/);

    // Keyboard tab navigation (ArrowLeft from Evidence returns to Contractor)
    fireEvent.keyDown(screen.getByRole("tab", { name: /Evidence/i }), { key: "ArrowLeft" });
    expect(screen.getByRole("tab", { name: /Contractor/i })).toHaveAttribute("aria-selected", "true");

    // Brand repository & demo links (v7 video 4pn6nsOD5uY)
    expect(screen.getByTestId("repo-link")).toHaveAttribute("href", "https://github.com/sidecoo/veilroll");
    expect(screen.getByTestId("repo-link-header")).toHaveAttribute("href", "https://github.com/sidecoo/veilroll");
    expect(screen.getByTestId("demo-video-link-header")).toHaveAttribute("href", "https://youtu.be/4pn6nsOD5uY");

    // Zero outbound network requests on initial render & offline workflows
    expect(fetchCalls).toEqual([]);
    cleanup();
  });

  it("renders standalone Air-Gapped /offline.html app strictly without live network controls, loading Scope D by default with BN254 trust boundary", () => {
    render(<OfflineApp />);
    expect(screen.getByTestId("offline-mode-subtitle")).toHaveTextContent(/This audit page works offline/i);
    expect(screen.getByTestId("offline-csp-badge")).toHaveTextContent(/CONNECT-SRC 'NONE'/i);
    expect(screen.queryByTestId("verify-live-enclave-btn")).not.toBeInTheDocument();
    expect(screen.getByTestId("tier1-status")).toHaveTextContent(/BROWSER CRYPTO VERIFIED/i);
    expect(screen.getByTestId("mode-browser-shielded-bundle")).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByTestId("bn254-trust-boundary-panel")).toHaveTextContent(
      /without relying on Groth16 soundness\. Hinkal's pool solvency still does\./i,
    );
    expect(fetchCalls).toEqual([]);
    cleanup();
  });

  it("supports initialTab='payer' for /pay direct entry and EIP-191 local signing with zero network calls", async () => {
    const testWallet = new Wallet("0x" + "59".repeat(32));
    const mockRequest = vi.fn(async ({ method, params }: { method: string; params?: unknown[] }) => {
      if (method === "eth_requestAccounts") return [testWallet.address];
      if (method === "personal_sign") {
        const hexMsg = String(params?.[0] ?? "");
        const bytes = new Uint8Array(
          hexMsg
            .replace(/^0x/i, "")
            .match(/.{1,2}/g)!
            .map((b) => parseInt(b, 16)),
        );
        const utf8 = new TextDecoder().decode(bytes);
        return testWallet.signMessage(utf8);
      }
      throw new Error(`Unexpected EIP-1193 method: ${method}`);
    });
    const prevEth = window.ethereum;
    window.ethereum = { request: mockRequest };

    try {
      render(<App initialTab="payer" />);
      expect(screen.getByTestId("live-pay-console")).toBeInTheDocument();

      fireEvent.click(screen.getByTestId("sign-manifest-wallet-btn"));
      await waitFor(() => {
        expect(screen.getByTestId("eip191-sign-status")).toHaveTextContent(/EIP-191 SIGNED \(WALLET · 0 NETWORK\)/i);
      });
      expect(screen.getByTestId("eip191-recovered-signer")).toHaveTextContent(testWallet.address);
      expect(mockRequest).toHaveBeenCalledWith(expect.objectContaining({ method: "personal_sign" }));

      fireEvent.click(screen.getByTestId("sign-manifest-ephemeral-btn"));
      await waitFor(() => {
        expect(screen.getByTestId("eip191-sign-status")).toHaveTextContent(/EPHEMERAL KEY · 0 NETWORK/i);
      });

      expect(fetchCalls).toEqual([]);
      cleanup();
    } finally {
      window.ethereum = prevEth;
    }
  });
});

describe("Security, Dual-Boundary CSP, Zero-CDN & Evidence Integrity", () => {
  it("enforces split CSP (_headers ! Content-Security-Policy for /offline.html connect-src 'none' & allowlisted /pay) and zero external CDNs", () => {
    expect(existsSync(path.join(REPO_ROOT, "LICENSE"))).toBe(true);
    expect(readFileSync(path.join(REPO_ROOT, "LICENSE"), "utf8")).toContain("MIT License");

    const offlineHtml = readFileSync(path.join(WEB_ROOT, "offline.html"), "utf8");
    const headers = readFileSync(path.join(WEB_ROOT, "public/_headers"), "utf8");
    expect(offlineHtml).toContain("connect-src 'none'");
    expect(offlineHtml).toContain("object-src 'none'");
    expect(headers).toContain("! Content-Security-Policy");
    expect(headers).toContain("/offline.html");
    expect(headers).toContain("connect-src 'none'");
    expect(headers).toContain("/pay");
    expect(headers).toContain("https://api.hinkal.io");
    expect(headers).toContain("https://raw.githubusercontent.com");
    expect(headers).toContain("frame-ancestors 'none'");
    expect(headers).toContain("X-Content-Type-Options: nosniff");

    // Ensure OfflineApp & offlineMain never import hinkalBrowserClient or @hinkal/common
    const offlineAppSrc = readFileSync(path.join(WEB_ROOT, "src/OfflineApp.tsx"), "utf8");
    const offlineMainSrc = readFileSync(path.join(WEB_ROOT, "src/offlineMain.tsx"), "utf8");
    expect(offlineAppSrc).not.toMatch(/@hinkal\/common|hinkalBrowserClient/);
    expect(offlineMainSrc).not.toMatch(/@hinkal\/common|hinkalBrowserClient/);

    const scanFiles: string[] = [
      path.join(WEB_ROOT, "index.html"),
      path.join(WEB_ROOT, "pay/index.html"),
      path.join(WEB_ROOT, "offline.html"),
      path.join(WEB_ROOT, "src/styles.css"),
      path.join(WEB_ROOT, "src/App.tsx"),
      path.join(WEB_ROOT, "src/OfflineApp.tsx"),
      ...readdirSync(path.join(WEB_ROOT, "src/components")).map((f) => path.join(WEB_ROOT, "src/components", f)),
      ...readdirSync(path.join(WEB_ROOT, "src/lib")).map((f) => path.join(WEB_ROOT, "src/lib", f)),
    ];

    const forbiddenCdn = /fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr|unpkg\.com|cdnjs\.cloudflare|googletagmanager/i;
    const forbiddenCryptoDup = /\bposeidon4\s*\(|keccak256\s*\(\s*coder\.encode\s*\(/;
    const forbiddenXss = /dangerouslySetInnerHTML/;

    for (const file of scanFiles) {
      const content = readFileSync(file, "utf8");
      expect(content, file).not.toMatch(forbiddenCdn);
      expect(content, file).not.toMatch(forbiddenXss);
      expect(content, file).not.toMatch(/boowenchen\/veilroll/i);
      if (file.endsWith(".ts") || file.endsWith(".tsx")) {
        expect(content, `duplicate crypto in ${file}`).not.toMatch(forbiddenCryptoDup);
      }
    }
  });

  it("verifies every ref in root evidence.json exists and visibility.json matches expected actors", () => {
    expect(EVIDENCE_ITEMS.length).toBeGreaterThanOrEqual(10);
    for (const item of EVIDENCE_ITEMS) {
      expect(["tx", "test", "audit", "benchmark", "proof", "route"]).toContain(item.kind);
      expect(item.chain).toBe("bsc");
      if (item.ref.startsWith("0x")) {
        expect(item.ref).toMatch(/^0x[0-9a-fA-F]{64}$/);
      } else {
        const fullPath = path.join(REPO_ROOT, item.ref);
        expect(existsSync(fullPath), `Missing evidence ref: ${item.ref}`).toBe(true);
      }
    }
    expect(VISIBILITY_DATA.actors).toContain("Hinkal enclave");
    const privAmtFact = VISIBILITY_DATA.facts.find((f) => f.fact === "Amount paid to a private-address contractor");
    expect(privAmtFact?.visible_to).toContain("Hinkal relayer");
    expect(EVIDENCE_ITEMS.some((e) => e.ref === "docs/REDTEAM-REPORT.md")).toBe(true);
    expect(STRYKER_MUTATION_AUDIT.files.find((f) => f.file === "src/commitment.ts")?.scorePct).toBe(100);
  });

  it("VR-06: manifest leafHash and root change when payee label is modified", () => {
    const lines = parseManifestCsv(DEFAULT_PAYROLL_CSV, { [USDT_BSC]: 18 });
    const root1 = buildManifestRoot(lines);
    const tampered = lines.map((l, i) => (i === 0 ? { ...l, payee: "Impersonated Contractor" } : l));
    expect(buildManifestRoot(tampered)).not.toBe(root1);
  });

  it("VR-07 & VR-12.4: rejects duplicate stealth padding, BN254 prime aliasing, amount overflow, and padded CSV fields", () => {
    const parts = PRIVATE_ADDR_1.split(",");
    const padded = ["0x00" + parts[0]!.slice(2), parts[1], parts[2], parts[3], parts[4], parts[5]].join(",");
    const aliased = ["0x" + (BigInt(parts[0]!) + BN254_FIELD_PRIME).toString(16), parts[1], parts[2], parts[3], parts[4], parts[5]].join(",");
    expect(() => parsePrivateAddress(aliased)).toThrow(/BN254_FIELD_PRIME/);
    expect(() => parseAmount(BN254_FIELD_PRIME.toString(), 0)).toThrow(ManifestError);

    const head = "seq,lineId,payee,method,address,token,amount,memo,salt\n";
    const s1 = "0x" + "01".repeat(32);
    const s2 = "0x" + "02".repeat(32);
    const dupCsv =
      head +
      `1,L1,p1,private,"${PRIVATE_ADDR_1}",${USDT_BSC},10,,${s1}\n` +
      `2,L2,p2,private,"${padded}",${USDT_BSC},10,,${s2}\n`;
    expect(() => parseManifestCsv(dupCsv, { [USDT_BSC]: 18 })).toThrow(/duplicate address/);

    const spaceCsv = head + ` 1 ,L1,p1,public,0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1,${USDT_BSC},10,,${s1}\n`;
    expect(() => parseManifestCsv(spaceCsv, { [USDT_BSC]: 18 })).toThrow(/bad seq/);
  });

  it("VR-06/VR-07 parity: web parseManifestCsv canonicalises private stealth to 64 lowercase hex", () => {
    const parsed = parsePrivateAddress(`0x12ab,1,2,3,4,0x${"AB".repeat(32)}`);
    expect(parsed.stealthAddress).toBe("0x" + "12ab".padStart(64, "0"));
    expect(parsed.encryptionKey).toBe("0x" + "ab".repeat(32));
  });
});

describe("/pay Live Client Guards, Polling/Resume & Dynamic Layer-4 Enclave Rotation", () => {
  it("decodes real BSC mainnet m_index() (2^199 + N) to exact leaf count 1,586 instead of quintillions", () => {
    const realMainnetRawMIndex = HINKAL_TREE_OFFSET + 1586n;
    expect(decodeHinkalLeafCount(realMainnetRawMIndex)).toBe(1586);
    expect(decodeHinkalLeafCount(HINKAL_TREE_OFFSET)).toBe(0);
    expect(decodeHinkalLeafCount(HINKAL_TREE_OFFSET + 1363n)).toBe(1363);
  });

  it("blocks silent line skipping on mixed payroll, blocks demo placeholder recipients, and passes clean 1->3 default template", async () => {
    const runnableLines = parseManifestCsv(DEFAULT_PR_BATCH_1_TO_3_CSV, { [USDT_BSC]: 18 });
    expect(validateLiveLinesForMode("private_routing", runnableLines).ok).toBe(true);

    const defaultLines = parseManifestCsv(DEFAULT_PAYROLL_CSV, { [USDT_BSC]: 18 });
    const mixedCheck = validateLiveLinesForMode("private_routing", defaultLines);
    expect(mixedCheck.ok).toBe(false);
    expect(mixedCheck.skippedLineIds).toEqual(["PAY-01", "PAY-02"]);

    await expect(
      executeLiveHinkalPayout({ mode: "private_routing", lines: defaultLines }),
    ).rejects.toThrow(/PAY-01, PAY-02/);

    const samplePrLines = parseManifestCsv(BATCH_PRIVATE_ROUTING_CSV, { [USDT_BSC]: 18 });
    const placeholderCheck = validateLiveLinesForMode("private_routing", samplePrLines);
    expect(placeholderCheck.ok).toBe(false);
    expect(placeholderCheck.placeholderLineIds).toEqual(["PR-B1", "PR-B2"]);
  });

  it("executeLiveHinkalPayout covers success, timeout + scheduleId resume, and schedule failure", async () => {
    clearSavedPendingSchedule();
    const recA = "0x2222222222222222222222222222222222222222";
    const recB = "0x3333333333333333333333333333333333333333";
    const csv = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,PR-1,Alice,private_routing,${recA},${USDT_BSC},0.50,batch,0x${"11".repeat(32)}`,
      `2,PR-2,Bob,private_routing,${recB},${USDT_BSC},0.50,batch,0x${"22".repeat(32)}`,
    ].join("\n");
    const lines = parseManifestCsv(csv, { [USDT_BSC]: 18 });
    const padAddr = (a: string) => "0x" + a.toLowerCase().replace(/^0x/, "").padStart(64, "0");
    const halfHex = "0x" + (500_000_000_000_000_000n).toString(16).padStart(64, "0");
    const wdHash = "0x" + "ee".repeat(32);
    const depHash = "0x" + "dd".repeat(32);
    const mockPayloads = [
      {
        tx: { hash: wdHash, from: "0xb8d5e90d8baf0650e5b9d6bb988c6dd206f4baad", to: HINKAL_BSC, input: "0x" },
        receipt: {
          status: "0x1",
          transactionHash: wdHash,
          blockNumber: "0x86b75b8",
          logs: [
            { address: USDT_BSC, topics: [TOPIC_TRANSFER, padAddr(HINKAL_BSC), padAddr(recA)], data: halfHex, logIndex: "0x1" },
            { address: USDT_BSC, topics: [TOPIC_TRANSFER, padAddr(HINKAL_BSC), padAddr(recB)], data: halfHex, logIndex: "0x2" },
          ],
        },
      },
    ];

    // 1. Success path (pending -> completed + ERC-20 Transfer verified + Unix timestamp txCompletionTime >= 1_700_000_000!)
    let polls = 0;
    let capturedCompletionTime: number | undefined;
    const okOutcome = await executeLiveHinkalPayout({
      mode: "private_routing",
      lines,
      delaySeconds: 300,
      overrides: {
        connectWallet: async () => ({ provider: null, address: "0x1111111111111111111111111111111111111111", chainId: 56 }),
        createHinkal: async () => ({
          deposit: async () => "0x",
          transfer: async () => "0x",
          depositAndWithdraw: async (_c, _t, _amts, _addrs, txCompletionTime) => {
            capturedCompletionTime = txCompletionTime;
            return { depositTxHash: depHash, scheduleId: "sched-ok" };
          },
          checkSendTransactionStatus: async () => {
            polls++;
            if (polls === 1) return { transactions: [{ status: "pending" }] };
            return { transactions: [{ status: "completed", txHash: wdHash }, { status: "completed", txHash: wdHash }] };
          },
        }),
        fetchWithdrawalPayloads: async () => mockPayloads,
        pollTimeoutSeconds: 10,
        pollIntervalMs: 1,
        sleep: async () => {},
      },
    });
    expect(capturedCompletionTime).toBeDefined();
    expect(capturedCompletionTime!).toBeGreaterThanOrEqual(MIN_VALID_TX_COMPLETION_TIME_SEC);
    expect(okOutcome.verifiedComplete).toBe(true);
    expect(okOutcome.scheduleStatus).toBe("completed");
    expect(okOutcome.txHashes).toEqual([wdHash]);

    // 2. Timeout path -> returns verifiedComplete: false (NOT green completed), persists scheduleId, resumes cleanly
    clearSavedPendingSchedule();
    const timedOutOutcome = await executeLiveHinkalPayout({
      mode: "private_routing",
      lines,
      delaySeconds: 300,
      overrides: {
        connectWallet: async () => ({ provider: null, address: "0x1111111111111111111111111111111111111111", chainId: 56 }),
        createHinkal: async () => ({
          deposit: async () => "0x",
          transfer: async () => "0x",
          depositAndWithdraw: async () => ({ depositTxHash: depHash, scheduleId: "sched-timeout" }),
          checkSendTransactionStatus: async () => ({ transactions: [{ status: "pending" }] }),
        }),
        fetchWithdrawalPayloads: async () => mockPayloads,
        pollTimeoutSeconds: 0,
        pollIntervalMs: 1,
        sleep: async () => {},
      },
    });
    expect(timedOutOutcome.verifiedComplete).toBe(false);
    expect(timedOutOutcome.timedOut).toBe(true);
    const saved = loadSavedPendingSchedule();
    expect(saved?.scheduleId).toBe("sched-timeout");
    expect(saved?.completed).toBe(false);

    const resumed = await resumeLivePrivateRoutingCheck(saved!, {
      checkStatus: async () => ({ transactions: [{ status: "completed", txHash: wdHash }] }),
      fetchWithdrawalPayloads: async () => mockPayloads,
      pollTimeoutSeconds: 5,
      pollIntervalMs: 1,
      sleep: async () => {},
    });
    expect(resumed.verifiedComplete).toBe(true);
    expect(loadSavedPendingSchedule()?.completed).toBe(true);

    // 3. Schedule failure (deposit_failed) MUST reject with error
    await expect(
      executeLiveHinkalPayout({
        mode: "private_routing",
        lines,
        delaySeconds: 300,
        overrides: {
          connectWallet: async () => ({ provider: null, address: "0x1111111111111111111111111111111111111111", chainId: 56 }),
          createHinkal: async () => ({
            deposit: async () => "0x",
            transfer: async () => "0x",
            depositAndWithdraw: async () => ({ depositTxHash: depHash, scheduleId: "sched-fail" }),
            checkSendTransactionStatus: async () => ({ transactions: [{ status: "deposit_failed" }] }),
          }),
          pollTimeoutSeconds: 5,
          pollIntervalMs: 1,
          sleep: async () => {},
        },
      }),
    ).rejects.toThrow(/deposit_failed/);
    clearSavedPendingSchedule();
  });

  it("executeLiveHinkalPayout confirms mode='deposit' and sequentially confirms + syncs resetMerkle([56]) between mode='transfer' legs", async () => {
    const csv = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,SD-1,C1,private,"${PRIVATE_ADDR_1}",${USDT_BSC},0.50,mode-a,0x${"11".repeat(32)}`,
      `2,SD-2,C2,private,"0x07c1e5b28f3a94d6028e1c4b7a9d3f5e61b2c3d4e5f60718293a4b5c6d7e8f90,2184930219,3847561920,5829103847,6910293847,0x9f8e7d6c5b4a39281706f5e4d3c2b1a0ffeeddccbbaa99887766554433221100",${USDT_BSC},0.50,mode-a,0x${"22".repeat(32)}`,
    ].join("\n");
    const privLines = parseManifestCsv(csv, { [USDT_BSC]: 18 });
    const confirmedHashes: string[] = [];
    const resetCalls: (number[] | undefined)[] = [];

    const depOut = await executeLiveHinkalPayout({
      mode: "deposit",
      lines: privLines,
      depositAmountWei: 1_600_000_000_000_000_000n,
      overrides: {
        connectWallet: async () => ({ provider: null, address: "0x1111111111111111111111111111111111111111", chainId: 56 }),
        createHinkal: async () => ({
          deposit: async () => ({ hash: "0x" + "aa".repeat(32) }),
          transfer: async () => "0x",
          depositAndWithdraw: async () => ({}),
          checkSendTransactionStatus: async () => ({}),
        }),
        waitForTxConfirmed: async (h) => {
          confirmedHashes.push(h);
          return { blockNumber: 142_764_367 };
        },
      },
    });
    expect(depOut.verifiedComplete).toBe(true);
    expect(depOut.depositTxHash).toBe("0x" + "aa".repeat(32));
    expect(confirmedHashes).toEqual(["0x" + "aa".repeat(32)]);

    let leg = 0;
    const txOut = await executeLiveHinkalPayout({
      mode: "transfer",
      lines: privLines,
      overrides: {
        connectWallet: async () => ({ provider: null, address: "0x1111111111111111111111111111111111111111", chainId: 56 }),
        createHinkal: async () => ({
          deposit: async () => "0x",
          transfer: async () => {
            leg++;
            return { hash: "0x" + (leg === 1 ? "bb" : "cc").repeat(32) };
          },
          depositAndWithdraw: async () => ({}),
          checkSendTransactionStatus: async () => ({}),
          resetMerkle: async (chains) => {
            resetCalls.push(chains);
          },
        }),
        waitForTxConfirmed: async (h) => {
          confirmedHashes.push(h);
          return { blockNumber: 142_764_643 + leg };
        },
        transferSyncDelayMs: 0,
        sleep: async () => {},
      },
    });
    expect(txOut.verifiedComplete).toBe(true);
    expect(txOut.txHashes).toEqual(["0x" + "bb".repeat(32), "0x" + "cc".repeat(32)]);
    expect(resetCalls).toEqual([[56]]);
  });

  it("fetchAndVerifyLiveEnclaveAttestation cross-checks dynamic upstream Sigstore and degrades gracefully if upstream rotated while offline", async () => {
    const offline = verifyEnclaveAttestation({
      digestTxt: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt,
      bundleJson: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson,
    });
    expect(offline.ok).toBe(true);

    const realJwt20261230 =
      "eyJhbGciOiJSUzI1NiIsImtpZCI6ImM2OTE2MjFlMjMzNWE5NDZiYTllNmYwYjE2ODk4ZjhkMGY4NTlhZWMiLCJ0eXAiOiJKV1QifQ.eyJhdWQiOiItLS0tLUJFR0lOIFBVQkxJQyBLRVktLS0tLVxuTUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFc1ZNK1BxalZ4TWRRN1hyNytMU3BJNEpnbzF1VVxuZFUwNEhCVDErZkFTUzlCRzl6TzlKWWZqSm5FVmxXeVMxTnU2eHpuQWtpUlFxNHdZVi83Wk8vdURDZz09XG4tLS0tLUVORCBQVUJMSUMgS0VZLS0tLS1cbiIsImV4cCI6MTc5ODYxNTY2OSwiaWF0IjoxNzk4NjEyMDY5LCJpc3MiOiJodHRwczovL2NvbmZpZGVudGlhbGNvbXB1dGluZy5nb29nbGVhcGlzLmNvbSIsIm5iZiI6MTc5ODYxMjA2OSwic3ViIjoiaHR0cHM6Ly93d3cuZ29vZ2xlYXBpcy5jb20vY29tcHV0ZS92MS9wcm9qZWN0cy9oZW5jbGF2ZS1wcm9qZWN0L3pvbmVzL3VzLWNlbnRyYWwxLWIvaW5zdGFuY2VzL3Byb2QtZW5jbGF2ZS1hcGktbDR0ciIsImVhdF9ub25jZSI6InZlaWxyb2xsLWNoZWNrLTIwMjYxMjMwIiwiZWF0X3Byb2ZpbGUiOiJodHRwczovL2Nsb3VkLmdvb2dsZS5jb20vY29uZmlkZW50aWFsLWNvbXB1dGluZy9jb25maWRlbnRpYWwtc3BhY2UvZG9jcy9yZWZlcmVuY2UvdG9rZW4tY2xhaW1zIiwic2VjYm9vdCI6dHJ1ZSwib2VtaWQiOjExMTI5LCJod21vZGVsIjoiR0NQX0FNRF9TRVYiLCJzd25hbWUiOiJDT05GSURFTlRJQUxfU1BBQ0UiLCJzd3ZlcnNpb24iOlsiMjYxMjAwIl0sImRiZ3N0YXQiOiJkaXNhYmxlZC1zaW5jZS1ib290Iiwic3VibW9kcyI6eyJjb25maWRlbnRpYWxfc3BhY2UiOnsic3VwcG9ydF9hdHRyaWJ1dGVzIjpbIkxBVEVTVCIsIlNUQUJMRSIsIlVTQUJMRSJdLCJtb25pdG9yaW5nX2VuYWJsZWQiOnsibWVtb3J5IjpmYWxzZX19LCJjb250YWluZXIiOnsiaW1hZ2VfcmVmZXJlbmNlIjoidXMtY2VudHJhbDEtZG9ja2VyLnBrZy5kZXYvaGVuY2xhdmUtcHJvamVjdC9lbmNsYXZlLWFwaS1wcm9kdWN0aW9uL2VuY2xhdmUtYXBpQHNoYTI1NjphMGQ5MTVmMjkwYjY1NGM4ZGU0ZmY1ZmUyYjU5ZGIzNjA4MjkzNDI1NGFmNjg4ODI0NjRmOGNiMDE0M2RkNzUxIiwiaW1hZ2VfZGlnZXN0Ijoic2hhMjU2OmEwZDkxNWYyOTBiNjU0YzhkZTRmZjVmZTJiNTlkYjM2MDgyOTM0MjU0YWY2ODg4MjQ2NGY4Y2IwMTQzZGQ3NTEiLCJyZXN0YXJ0X3BvbGljeSI6Ik5ldmVyIiwiaW1hZ2VfaWQiOiJzaGEyNTY6YjQ3Y2JmMjEzM2E0MzRhY2Q0MmVjNTAxZDJiMTgyMDAyMjVlNjM4ZDY0MTJhNjNhYWJjNGNhNzA2YjJhMmZmMCIsImVudiI6eyJDSVJDVUlUU19CVUNLRVRfTkFNRSI6ImhpbmthbC12ZXJpZmllcnMtdjQiLCJERVBMT1lNRU5UX01PREUiOiJwcm9kdWN0aW9uIiwiR0NQX1BST0pFQ1RfSUQiOiJoZW5jbGF2ZS1wcm9qZWN0IiwiR0NQX1JFR0lPTiI6InVzLWNlbnRyYWwxIiwiSE9TVE5BTUUiOiJwcm9kLWVuY2xhdmUtYXBpLWw0dHIiLCJLTVNfS0VZX05BTUUiOiJwcm9kLWVuY2xhdmUtYXBpLWtleS1zaGExIiwiS01TX0tFWV9SSU5HIjoicHJvZC1lbmNsYXZlLWFwaS1rZXlyaW5nIiwiS01TX0tFWV9WRVJTSU9OIjoiMSIsIk5PREVfT1BUSU9OUyI6Ii0tdXNlLW9wZW5zc2wtY2EiLCJOT0RFX1ZFUlNJT04iOiIyNC4yMi4xIiwiUEFUSCI6Ii91c3IvbG9jYWwvc2JpbjovdXNyL2xvY2FsL2JpbjovdXNyL3NiaW46L3Vzci9iaW46L3NiaW46L2JpbiIsIlBPUlQiOiI4MDAwIiwiV0lGX0FVRElFTkNFIjoiLy9pYW0uZ29vZ2xlYXBpcy5jb20vcHJvamVjdHMvNzM3MTM0MDY2MjkxL2xvY2F0aW9ucy9nbG9iYWwvd29ya2xvYWRJZGVudGl0eVBvb2xzL3Byb2QtZW5jbGF2ZS1hcGktcG9vbC9wcm92aWRlcnMvcHJvZC1lbmNsYXZlLWFwaS1jcy1wcm92aWRlciIsIllBUk5fVkVSU0lPTiI6IjEuMjIuMjIifSwiYXJncyI6WyIvZW50cnlwb2ludC5zaCJdLCJpbWFnZV9zaWduYXR1cmVzIjpbeyJrZXlfaWQiOiI1ZDMwNGI2MjE3NjNhYTkxY2U5ODU2MjE5ZTE4MDJhOWVlMzg3Yjc1NDkxMGJjNmI1YmYwYWU0MmJlZmMyYTg0Iiwic2lnbmF0dXJlIjoiTUVVQ0lRRDVYRzByMHRyMUg5Z2FvOWFPUitjL0lBVENoUzJjMUlpRktRcGZNSkEvNHdJZ0xmQ2dFZk5kRWt4dUxWSnEvK1hlRzdhdjl4U0s3bEFpTUl3YUNKZ0drakU9Iiwic2lnbmF0dXJlX2FsZ29yaXRobSI6IkVDRFNBX1AyNTZfU0hBMjU2In1dfSwiZ2NlIjp7InpvbmUiOiJ1cy1jZW50cmFsMS1iIiwicHJvamVjdF9pZCI6ImhlbmNsYXZlLXByb2plY3QiLCJwcm9qZWN0X251bWJlciI6IjczNzEzNDA2NjI5MSIsImluc3RhbmNlX25hbWUiOiJwcm9kLWVuY2xhdmUtYXBpLWw0dHIiLCJpbnN0YW5jZV9pZCI6Ijg2ODg4Nzk2OTc5NzAyMzE1MzcifX0sImdvb2dsZV9zZXJ2aWNlX2FjY291bnRzIjpbInByb2QtZW5jbGF2ZS1hcGktb3BlcmF0b3JAaGVuY2xhdmUtcHJvamVjdC5pYW0uZ3NlcnZpY2VhY2NvdW50LmNvbSIsInByb2QtZW5jbGF2ZS1hcGktc2FAaGVuY2xhdmUtcHJvamVjdC5pYW0uZ3NlcnZpY2VhY2NvdW50LmNvbSJdfQ.KcO0NxE_4P38QX4I6YDM_461SRzK3z_n90QdvpPILqI8EwtdlKXcb1dXaLuG3-yZDvKp-Sfyyg2DQFEeYaaK37a9RVxTe4Fsoxzcp5nD3_ae75TZdkJFpB_lYu0yrGPjSvN7bwSePVZOR9rJ9QaxYyxvBY-Yc38XFQOsQpZMu3LGGtl_Iop9v7nCUYjudmla8VQ4X60hp7jdr0w5VrEMwqp0zC3UJgb9pfEE8r7_nSxSYcqjOe9qCYow0VtCAUXtQtMSuOJAH2apQ4_EJncPk-5uEZNMvAe6DbZHXbxYi0AGFUzZ6_8hS_ABdQ_jqn2vKd0M4-fdzZiuY8qr452fYA";
    const pubKeyPem =
      "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsVM+PqjVxMdQ7Xr7+LSpI4Jgo1uU\ndU04HBT1+fASS9BG9zO9JYfjJnEVlWyS1Nu6xznAkiRQq4wYV/7ZO/uDCg==\n-----END PUBLIC KEY-----";

    const mockFetch: typeof fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/production/digest.txt")) {
        return new Response(OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt, { status: 200 });
      }
      if (url.includes("/production/bundle.json")) {
        return new Response(OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson, { status: 200 });
      }
      return new Response(
        JSON.stringify({
          jwt: realJwt20261230,
          imageDigest: "sha256:a0d915f290b654c8de4ff5fe2b59db36082934254af68882464f8cb0143dd751",
          nonce: "veilroll-check-20261230",
          verificationPublicKey: pubKeyPem,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }) as typeof fetch;

    const live = await fetchAndVerifyLiveEnclaveAttestation(offline, {
      fetchFn: mockFetch,
      nonce: "veilroll-check-20261230",
      nowSec: 1798612100,
    });
    expect(live.sigstoreSource).toBe("live_upstream_github");
    expect(live.result.ok).toBe(true);
    expect(live.result.checks.verificationKeyBoundToAud).toBe(true);
    expect(live.upstreamSyncPending).toBe(false);

    // If GitHub raw is unreachable and pinned snapshot has an older digest, hardware-valid JWT surfaces amber upstreamSyncPending (not forgery!)
    const stalePinned = { ...offline, imageDigest: "sha256:" + "d".repeat(64) };
    const offlineFallbackFetch: typeof fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("raw.githubusercontent.com")) return new Response("offline", { status: 503 });
      return new Response(
        JSON.stringify({
          jwt: realJwt20261230,
          imageDigest: "sha256:a0d915f290b654c8de4ff5fe2b59db36082934254af68882464f8cb0143dd751",
          nonce: "veilroll-check-20261230",
          verificationPublicKey: pubKeyPem,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }) as typeof fetch;

    const rotatedRes = await fetchAndVerifyLiveEnclaveAttestation(stalePinned, {
      fetchFn: offlineFallbackFetch,
      nonce: "veilroll-check-20261230",
      nowSec: 1798612100,
    });
    expect(rotatedRes.sigstoreSource).toBe("pinned_snapshot");
    expect(rotatedRes.result.ok).toBe(false);
    expect(rotatedRes.upstreamRotated).toBe(true);
    expect(rotatedRes.upstreamSyncPending).toBe(true);
  });
});

describe("Contractor Invoice Links, Local ISO 18004 SVG QR, 5 Security Benchmarks & Single-File Offline Auditor Bundle", () => {
  it("encodes short & long Hinkal shielded invoice URLs into valid local ISO 18004 SVG QR matrices with zero external calls", () => {
    const shortQr = encodeQrCode("https://veilroll.sidecoo.com/pay#invoice=demo", { ecc: "M" });
    expect(shortQr.version).toBeGreaterThanOrEqual(2);
    expect(shortQr.size).toBe(shortQr.version * 4 + 17);
    // Verify 7x7 finder outer ring + 3x3 center at top-left, top-right, bottom-left
    expect(shortQr.modules[0]![0]).toBe(true);
    expect(shortQr.modules[3]![3]).toBe(true);
    expect(shortQr.modules[1]![1]).toBe(false);
    expect(shortQr.modules[0]![shortQr.size - 1]).toBe(true);
    expect(shortQr.modules[shortQr.size - 1]![0]).toBe(true);
    // Verify dark module at (col=8, row=size-8)
    expect(shortQr.modules[shortQr.size - 8]![8]).toBe(true);
    // Verify timing patterns alternate along row 6 and col 6
    expect(shortQr.modules[6]![8]).toBe(true);
    expect(shortQr.modules[6]![9]).toBe(false);
    expect(shortQr.svgPath.length).toBeGreaterThan(20);

    // Full Hinkal Mode B shielded invoice URL (~450+ bytes) must encode cleanly without throwing
    const shieldedLink = buildContractorInvoiceLink({
      payee: "Core ZK Contractor",
      method: "private",
      address: PRIVATE_ADDR_1,
      amount: "125.50",
      memo: "2026-12 shielded milestone",
    });
    const longQr = encodeQrCode(shieldedLink.url);
    expect(longQr.version).toBeGreaterThanOrEqual(10);
    expect(longQr.svgPath.length).toBeGreaterThan(100);

    const svgDoc = buildStandaloneQrSvgDocument(longQr, "Veilroll Invoice QR");
    expect(svgDoc).toContain("<svg");
    expect(svgDoc).toContain(longQr.svgPath);
    expect(svgDoc).not.toMatch(/https?:\/\/(?!www\.w3\.org\/2000\/svg)/i);
    expect(fetchCalls).toEqual([]);
  });

  it("builds, verifies, rejects tampered contractor invoice links, and deduplicates CSV manifest import", () => {
    const builtPr = buildContractorInvoiceLink({
      payee: "Security Auditor",
      method: "private_routing",
      address: "0x2222222222222222222222222222222222222222",
      amount: "0.50",
      memo: "sprint-42",
    });
    expect(builtPr.fragment).toMatch(/^#invoice=[A-Za-z0-9_-]+\.[0-9a-f]{16}$/);

    const okParsed = parseContractorInvoiceLink(builtPr.url);
    expect(okParsed.ok).toBe(true);
    if (okParsed.ok) {
      expect(okParsed.invoice.payee).toBe("Security Auditor");
      expect(okParsed.invoice.method).toBe("private_routing");
      expect(okParsed.invoice.amount).toBe("0.50");
      expect(okParsed.invoice.checksum).toBe(builtPr.invoice.checksum);
    }

    // Tampered checksum or truncated payload fails closed
    const badChecksum = builtPr.url.slice(0, -1) + (builtPr.url.endsWith("0") ? "1" : "0");
    const badRes = parseContractorInvoiceLink(badChecksum);
    expect(badRes.ok).toBe(false);
    if (!badRes.ok) expect(badRes.error).toMatch(/checksum mismatch/i);

    const truncated = parseContractorInvoiceLink(builtPr.fragment.slice(0, 20));
    expect(truncated.ok).toBe(false);

    // Shielded Mode B invoice link round-trip + manifest CSV append + idempotent dedupe
    const builtShielded = buildContractorInvoiceLink({
      payee: "Shielded Engineer",
      method: "private",
      address: PRIVATE_ADDR_1,
      amount: "250",
      memo: "dec-retainer",
    });
    const parsedShielded = parseContractorInvoiceLink(builtShielded.fragment);
    expect(parsedShielded.ok).toBe(true);
    if (parsedShielded.ok) {
      const app1 = appendInvoiceToManifestCsv(BATCH_PRIVATE_ROUTING_CSV, parsedShielded.invoice);
      expect(app1.alreadyPresent).toBe(false);
      expect(app1.lineId).toBe("INV-01");
      expect(app1.seq).toBe(3);
      expect(app1.csv).toContain("Shielded Engineer");
      expect(parseManifestCsv(app1.csv, { [USDT_BSC]: 18 })).toHaveLength(3);

      // Re-importing the exact same invoice deduplicates cleanly
      const app2 = appendInvoiceToManifestCsv(app1.csv, parsedShielded.invoice);
      expect(app2.alreadyPresent).toBe(true);
      expect(app2.conflict).toBeUndefined();
      expect(app2.csv).toBe(app1.csv);
    }

    // Two distinct contractors with IDENTICAL amounts (0.50 USDT each) MUST both import cleanly using per-invoice salts
    const invA = buildContractorInvoiceLink({
      payee: "Contractor Alpha",
      method: "private_routing",
      address: "0x2222222222222222222222222222222222222222",
      amount: "0.50",
      memo: "milestone",
      invoiceSalt: "salt-alpha",
    });
    const invB = buildContractorInvoiceLink({
      payee: "Contractor Beta",
      method: "private_routing",
      address: "0x3333333333333333333333333333333333333333",
      amount: "0.50",
      memo: "milestone",
      invoiceSalt: "salt-beta",
    });
    const rA = appendInvoiceToManifestCsv(BATCH_PRIVATE_ROUTING_CSV, invA.invoice);
    const rB = appendInvoiceToManifestCsv(rA.csv, invB.invoice);
    expect(rA.alreadyPresent).toBe(false);
    expect(rB.alreadyPresent).toBe(false);
    expect(rB.conflict).toBeUndefined();
    expect(parseManifestCsv(rB.csv, { [USDT_BSC]: 18 })).toHaveLength(4);

    // Second invoice for the SAME address with a DIFFERENT amount MUST return explicit conflict (NEVER silent alreadyPresent!)
    const invA2 = buildContractorInvoiceLink({
      payee: "Contractor Alpha",
      method: "private_routing",
      address: "0x2222222222222222222222222222222222222222",
      amount: "1.25",
      memo: "second-milestone",
      invoiceSalt: "salt-alpha-2",
    });
    const rConflict = appendInvoiceToManifestCsv(rB.csv, invA2.invoice);
    expect(rConflict.alreadyPresent).toBe(false);
    expect(rConflict.conflict).toBeDefined();
    expect(rConflict.conflict?.existingLineId).toBe("INV-01");
    expect(rConflict.conflict?.reason).toMatch(/1\.25 USDT.*NOT silently skipped/i);
  });

  it("renders 5 enterprise security benchmarks on Overview and auto-imports verified #invoice= links into /pay payroll table", () => {
    // 1. Overview security benchmarks + quick-entry button to Request Shielded Payment
    render(<App />);
    expect(screen.getByTestId("security-benchmarks-table")).toBeInTheDocument();
    expect(screen.getByTestId("benchmark-row-zero-custody")).toHaveTextContent(/0 POST requests/i);
    expect(screen.getByTestId("benchmark-row-all-four-patterns")).toHaveTextContent(/Shielded→Shielded/i);
    expect(screen.getByTestId("benchmark-row-split-csp")).toHaveTextContent(/connect-src 'none'/i);
    expect(screen.getByTestId("benchmark-row-enclave-attestation")).toHaveTextContent(/PR #4/i);
    expect(screen.getByTestId("benchmark-row-poseidon-conservation")).toHaveTextContent(/0n wei conservation delta/i);
    expect(screen.getByTestId("upstream-pr4-link")).toHaveAttribute(
      "href",
      "https://github.com/Hinkal-Protocol/Hinkal-API-Enclave/pull/4",
    );

    // Quick-entry button navigates to /pay and shows ContractorInvoiceWidget with local SVG QR
    fireEvent.click(screen.getByTestId("cta-request-payment"));
    expect(screen.getByTestId("contractor-invoice-widget")).toBeInTheDocument();
    expect(screen.getByTestId("invoice-local-qr-svg")).toBeInTheDocument();

    // Test tamper rejection directly inside widget
    fireEvent.click(screen.getByTestId("invoice-test-tamper-btn"));
    expect(screen.getByTestId("invoice-paste-status")).toHaveTextContent(/checksum mismatch/i);

    // Direct append adds INV-01 to /pay payroll manifest table
    fireEvent.click(screen.getByTestId("invoice-append-to-pay-btn"));
    expect(screen.getByTestId("payroll-row-INV-01")).toBeInTheDocument();
    cleanup();

    // 2. Opening /pay with a verified #invoice= URL hash auto-routes to /pay and auto-imports the line item
    const freshInvoice = buildContractorInvoiceLink({
      payee: "Hash Auto-Import Payee",
      method: "private_routing",
      address: "0x4444444444444444444444444444444444444444",
      amount: "1.00",
      memo: "auto-hash-test",
    });
    const prevHash = window.location.hash;
    try {
      window.location.hash = freshInvoice.fragment;
      render(<App />);
      expect(screen.getByTestId("live-pay-console")).toBeInTheDocument();
      expect(screen.getByTestId("invoice-auto-import-banner")).toHaveTextContent(/Hash Auto-Import Payee/i);
      expect(screen.getByTestId("payroll-row-INV-01")).toHaveTextContent(/1\.00|1/);
      cleanup();

      // Tampered #invoice= hash fails closed with error alert and does NOT insert INV-01
      window.location.hash = freshInvoice.fragment.slice(0, -1) + (freshInvoice.fragment.endsWith("a") ? "b" : "a");
      render(<App />);
      expect(screen.getByTestId("invoice-auto-import-error")).toHaveTextContent(/checksum mismatch/i);
      expect(screen.queryByTestId("payroll-row-INV-01")).not.toBeInTheDocument();
      cleanup();
    } finally {
      window.location.hash = prevHash;
    }
    expect(fetchCalls).toEqual([]);
  });

  it("exports Single-File Offline Auditor Bundle (Verified Audit Proof JSON & air-gapped HTML) from /offline with reportHash, Poseidon4 root, Sigstore & EIP-191", () => {
    const bundleResult = verifyAuditBundle(MAINNET_AUDIT_BUNDLE_2026_12_18, "built-in-mainnet-proof");
    const enclaveResult = verifyEnclaveAttestation({
      digestTxt: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.digestTxt,
      bundleJson: OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT.bundleJson,
    });
    const pkg = buildVerifiedAuditProofPackage({
      bundle: MAINNET_AUDIT_BUNDLE_2026_12_18,
      bundleResult,
      enclaveResult,
      offlineOnly: true,
      generatedAtUtc: "2026-12-31T02:45:00.000Z",
    });

    expect(pkg.schema).toBe("veilroll/v6/verified-audit-proof");
    expect(pkg.principle).toBe("Verify what someone says without compromising their privacy.");
    expect(pkg.airGapBoundary.contentSecurityPolicy).toBe("connect-src 'none'");
    expect(pkg.airGapBoundary.outboundNetworkRequests).toBe(0);
    expect(pkg.digests.cliReportHash).toBe("4aed045bc0ee2078fc265342d5a5cb25e7e0915e7af9ce65ec6efba032cf7f1c");
    expect(pkg.digests.cliReportHashMatched).toBe(true);
    expect(pkg.digests.proofPackageSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(pkg.bn254Poseidon4Merkle.fullTreeLeafCount).toBe(1586);
    expect(pkg.bn254Poseidon4Merkle.fullTreePoseidonRoot).toBe(
      "0x07eaa17ac441afbf32d96525ee1022675a0fcb4154467b12ebcff7275feba179",
    );
    expect(pkg.bn254Poseidon4Merkle.perLinePoseidon4Checks[0]?.matched).toBe(true);
    expect(pkg.sigstoreEnclaveVerification.ok).toBe(true);
    expect(pkg.sigstoreEnclaveVerification.checks.fulcioCaSignatureOk).toBe(true);
    expect(pkg.sigstoreEnclaveVerification.checks.rekorSetSignatureOk).toBe(true);
    expect(pkg.sigstoreEnclaveVerification.checks.ecdsaP256SignatureOk).toBe(true);
    expect(pkg.eip191Signatures.payerManifestEnvelope.verified).toBe(true);
    expect(pkg.eip191Signatures.payerManifestEnvelope.signature).toMatch(/^0x[0-9a-f]{130}$/i);
    expect(pkg.eip191Signatures.cliAuditorAttestation.status).toBe("ATTESTED_BY_CLI_AUDITOR");
    expect(pkg.verdict.conservationDeltaWei).toBe("0");

    const htmlReport = buildSelfContainedOfflineReportHtml(pkg);
    expect(htmlReport).toContain("connect-src 'none'");
    expect(htmlReport).toContain("script-src 'none'");
    expect(htmlReport).toContain(pkg.digests.cliReportHash!);
    expect(htmlReport).toContain(pkg.bn254Poseidon4Merkle.fullTreePoseidonRoot);
    expect(htmlReport).not.toMatch(/<script\b/i);

    // Render OfflineApp and verify single-file export buttons work cleanly without outbound fetch
    const origCreateUrl = URL.createObjectURL;
    const origRevokeUrl = URL.revokeObjectURL;
    const createdUrls: string[] = [];
    URL.createObjectURL = vi.fn(() => {
      const u = `blob:veilroll-offline-${createdUrls.length}`;
      createdUrls.push(u);
      return u;
    });
    URL.revokeObjectURL = vi.fn();
    try {
      render(<OfflineApp />);
      expect(screen.getByTestId("offline-auditor-bundle-callout")).toHaveTextContent(
        /Verify what someone says without compromising their privacy\./i,
      );
      fireEvent.click(screen.getByTestId("download-verified-audit-proof-json"));
      fireEvent.click(screen.getByTestId("download-self-contained-report-html"));
      expect(createdUrls).toHaveLength(2);
      expect(fetchCalls).toEqual([]);
      cleanup();
    } finally {
      URL.createObjectURL = origCreateUrl;
      URL.revokeObjectURL = origRevokeUrl;
    }
  });

  it("displays the flagship 2027-01-01 Scope D /pay Browser Mode A 1->3 Shielded->Shielded proof table with 0 public recipients, staggered withdrawals & candid privacy note", () => {
    render(<App />);
    const card = screen.getByTestId("scope-d-proof-card");
    expect(card).toBeInTheDocument();
    expect(screen.getByTestId("scope-d-proof-badge")).toHaveTextContent(/\/pay BROWSER MODE A · 0 PUBLIC RECIPIENTS · 3\/3 POSEIDON4/i);
    expect(card).toHaveTextContent(/0\.50 USDT × 3/);
    expect(screen.getByTestId("scope-d-deposit-link")).toHaveAttribute(
      "href",
      "https://bscscan.com/tx/0xc0473ca6093af84d3cf27d589ad9f4839c5f0af98b4628c31d112c5f28c7c4d0",
    );
    expect(screen.getByTestId("scope-d-transfer-link-1")).toHaveAttribute(
      "href",
      "https://bscscan.com/tx/0x46825d51a60a5591a5f1eed9e8c28b7c2085032021cd7692ab432a37b6db9b9d",
    );
    expect(screen.getByTestId("scope-d-transfer-link-2")).toHaveAttribute(
      "href",
      "https://bscscan.com/tx/0x0f791d2e798c2c1179884ac277b4d20929b303bc678895f20d6d8fafbcbe2ff9",
    );
    expect(screen.getByTestId("scope-d-transfer-link-3")).toHaveAttribute(
      "href",
      "https://bscscan.com/tx/0x30343b13c71d0dacbf1919cc4469fbde91c72536beaf56d821dc7028650693a8",
    );
    expect(screen.getByTestId("scope-d-withdraw-link-1")).toHaveAttribute(
      "href",
      "https://bscscan.com/tx/0x9d00cd0621fb60f7bf631967068f3911dbc4cbf082db2bc2de5079ff3db73016",
    );
    expect(screen.getByTestId("scope-d-withdraw-link-2")).toHaveAttribute(
      "href",
      "https://bscscan.com/tx/0x4012e8e75b4f87c9cfeb6f59d638b99e03a3c5176b19eeb3302e72f3bad6f377",
    );
    expect(screen.getByTestId("scope-d-withdraw-link-3")).toHaveAttribute(
      "href",
      "https://bscscan.com/tx/0xd0cf6e5eda7265ade118f011c78a0638b5afe6f635652e32a0360779f471dd6d",
    );
    expect(screen.getByTestId("scope-d-honest-note")).toHaveTextContent(/125s/i);
    expect(screen.getByTestId("scope-d-honest-note")).toHaveTextContent(/enclave/i);
    expect(fetchCalls).toEqual([]);
    cleanup();
  });

  it("displays the live 2026-12-31 1->3 fresh-payer equal-denomination batch Private Routing proof with BscScan links and honest privacy note", () => {
    render(<App />);
    const card = screen.getByTestId("batch-pr-proof-card");
    expect(card).toBeInTheDocument();
    expect(screen.getByTestId("batch-pr-proof-badge")).toHaveTextContent(/1→3 BATCH LIVE · 3\/3 POSEIDON4 · NONCE=0 PAYER/i);
    expect(card).toHaveTextContent(/559aa239f4219c9a0fe88c6f/);
    expect(card).toHaveTextContent(/0\.50 USDT × 3/);
    expect(screen.getByTestId("batch-pr-deposit-link")).toHaveAttribute(
      "href",
      "https://bscscan.com/tx/0x53b834964821193b9f96e063734d986c8b270790ad4b0273e6c598f68065a28f",
    );
    expect(screen.getByTestId("batch-pr-withdraw-link-1")).toHaveAttribute(
      "href",
      "https://bscscan.com/tx/0x27e2637a68b3659a7ce4b0b4d6db8e8ab728b25776840e56e3a3e335af03d428",
    );
    expect(screen.getByTestId("batch-pr-withdraw-link-2")).toHaveAttribute(
      "href",
      "https://bscscan.com/tx/0x2bcf7b3a3965a6f00a0b4de9d8484b12819727d66f12b15ab30d319d995a5d6d",
    );
    expect(screen.getByTestId("batch-pr-withdraw-link-3")).toHaveAttribute(
      "href",
      "https://bscscan.com/tx/0xbb2c20ee08774d44a8763975a338574797aa099fecac94fbc661ec2e894e0656",
    );
    expect(screen.getByTestId("batch-pr-honest-note")).toHaveTextContent(/nonce=0/i);
    expect(screen.getByTestId("batch-pr-honest-note")).toHaveTextContent(/0\.50 USDT/i);
    expect(screen.getByTestId("batch-pr-honest-note")).toHaveTextContent(/Shielded → Shielded/i);
    expect(fetchCalls).toEqual([]);
    cleanup();
  });

  it("Hero Live Verify checks Scope D /pay Browser Mode A receipts -> PASS, Tamper 1 wei -> FAIL, dual-RPC consensus & honest RPC-unreachable degradation", async () => {
    const mockFetched = {
      rpcUrl: "https://bsc-dataseed.binance.org",
      secondaryRpcUrl: "https://bsc.rpc.blxrbdn.com",
      dualRpcReceiptConsensus: true,
      dualRpcRootConsensus: true,
      livePoolLeafCount: 1586,
      livePoolRoot: MERKLE_ROOT_PROOF.computedRoot,
      fetchedAtUtc: "2027-01-01T14:30:00.000Z",
      rpcRecords: MAINNET_BROWSER_SHIELDED_BUNDLE_2027_01_01.rpcRecords,
    };
    // Pure helper checks
    const passSummary = evaluateFetchedLatestPayroll(mockFetched, false);
    expect(passSummary.ok).toBe(true);
    expect(passSummary.dualRpcVerified).toBe(true);
    expect(passSummary.poseidonMatched).toBe(3);
    expect(passSummary.linesVerified).toBe(3);
    expect(passSummary.conservationDeltaWei).toBe("0");

    const failSummary = evaluateFetchedLatestPayroll(mockFetched, true);
    expect(failSummary.ok).toBe(false);
    expect(failSummary.problems.join(" ")).toMatch(/POSEIDON|AMOUNT|root|mismatch/i);

    // Dual-RPC fetcher consensus check (2 agreeing RPCs -> PASS; only 1 reachable RPC -> honest rejection)
    const recordsByHash = new Map(
      MAINNET_BROWSER_SHIELDED_BUNDLE_2027_01_01.rpcRecords.map((r) => [
        (r.tx.hash ?? r.receipt.transactionHash ?? "").toLowerCase(),
        r,
      ]),
    );
    const recordsByBlock = new Map(
      MAINNET_BROWSER_SHIELDED_BUNDLE_2027_01_01.rpcRecords.map((r) => [r.blockHeader.number.toLowerCase(), r.blockHeader]),
    );
    const mockDualTransport = async (_url: string, method: string, params: unknown[]) => {
      if (method === "eth_getTransactionByHash") return recordsByHash.get(String(params[0]).toLowerCase())?.tx ?? null;
      if (method === "eth_getTransactionReceipt") return recordsByHash.get(String(params[0]).toLowerCase())?.receipt ?? null;
      if (method === "eth_getBlockByNumber") return recordsByBlock.get(String(params[0]).toLowerCase()) ?? null;
      if (method === "eth_call") {
        const data = (params[0] as { data: string }).data;
        if (data === SEL_GET_ROOT_HASH) return MERKLE_ROOT_PROOF.computedRoot;
        if (data === SEL_M_INDEX) return "0x" + (LIVE_VERIFY_TREE_OFFSET + 1586n).toString(16).padStart(64, "0");
      }
      throw new Error(`Unexpected RPC method ${method}`);
    };
    const dualFetched = await fetchLatestPayrollLiveReceipts({
      rpcUrls: ["https://rpc-a.example", "https://rpc-b.example"],
      transport: mockDualTransport,
    });
    expect(dualFetched.dualRpcReceiptConsensus).toBe(true);
    expect(dualFetched.dualRpcRootConsensus).toBe(true);
    expect(dualFetched.livePoolLeafCount).toBe(1586);
    expect(dualFetched.secondaryRpcUrl).toBe("https://rpc-b.example");

    // Honest degradation: if only 1 of 2 RPCs responds, dual-RPC verification rejects instead of falling back
    await expect(
      fetchLatestPayrollLiveReceipts({
        rpcUrls: ["https://rpc-a.example", "https://rpc-down.example"],
        transport: async (url, method, params) => {
          if (url.includes("rpc-down")) throw new Error("RPC timeout");
          return mockDualTransport(url, method, params);
        },
      }),
    ).rejects.toThrow(/Dual-RPC.*unreachable/i);

    // Full 3-step UI journey + PASS + 1-wei FAIL on OverviewPage Hero
    render(
      <OverviewPage
        onOpenPay={() => {}}
        onOpenInvoiceRequest={() => {}}
        onOpenTamperLab={() => {}}
        onOpenAuditorPr={() => {}}
        onOpenContractor={() => {}}
        onFetchLatestReceipts={async () => mockFetched}
      />,
    );
    expect(screen.getByTestId("hero-scope-d-journey")).toBeInTheDocument();
    expect(screen.getByTestId("hero-step-1")).toHaveTextContent(/1\.60 USDT/);
    expect(screen.getByTestId("hero-step-2")).toHaveTextContent(/intentional 125s \(\+276 blocks\) delay between pool entry and first payout/i);
    expect(screen.getByTestId("hero-step-2")).toHaveTextContent(/0 public recipients/i);
    expect(screen.getByTestId("hero-step-3")).toHaveTextContent(/1,586-leaf/i);

    fireEvent.click(screen.getByTestId("hero-verify-latest-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("hero-live-verify-badge")).toHaveTextContent(
        /PASS · 3\/3 STEALTH POSEIDON4 · 0 PUBLIC RECIPIENTS LIVE/i,
      );
    });
    expect(screen.getByTestId("hero-live-verify-result")).toHaveTextContent(/Dual-RPC Verified/i);

    fireEvent.click(screen.getByTestId("hero-tamper-1wei-toggle"));
    await waitFor(() => {
      expect(screen.getByTestId("hero-live-verify-badge")).toHaveTextContent(/FAIL · 1 WEI TAMPER CAUGHT IN-BROWSER/i);
    });
    expect(screen.getByTestId("hero-live-verify-result")).toHaveTextContent(/500000000000000001/);
    cleanup();

    // Honest UI Degradation: when dual-RPC fails, displays explicit RPC UNREACHABLE state and NEVER marks static fallback PASS
    render(
      <OverviewPage
        onOpenPay={() => {}}
        onOpenInvoiceRequest={() => {}}
        onOpenTamperLab={() => {}}
        onOpenAuditorPr={() => {}}
        onOpenContractor={() => {}}
        onFetchLatestReceipts={async () => {
          throw new Error("Dual-RPC receipt verification unreachable (0/2 BSC RPCs)");
        }}
      />,
    );
    fireEvent.click(screen.getByTestId("hero-verify-latest-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("hero-live-verify-error")).toBeInTheDocument();
    });
    expect(screen.getByTestId("hero-live-verify-unreachable-badge")).toHaveTextContent(/RPC UNREACHABLE · NOT LIVE VERIFIED/i);
    expect(screen.getByTestId("hero-live-verify-error")).toHaveTextContent(/static embedded proof data is NOT marked as live verified/i);
    expect(screen.queryByTestId("hero-live-verify-result")).not.toBeInTheDocument();

    expect(fetchCalls).toEqual([]);
    cleanup();
  });
});
