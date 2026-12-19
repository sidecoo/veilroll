import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { App } from "../App";
import {
  DEFAULT_PAYROLL_CSV,
  PRIVATE_ADDR_1,
  applyCheatScenario,
  computePoseidonMerkleRoot,
  createSampleAuditWorld,
  reconcileOffline,
  sha256Hex,
  type CheatId,
} from "../lib/auditor";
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
    throw new Error("Unexpected outbound network call in offline workbench");
  }) as unknown as typeof fetch;
});

afterAll(() => {
  globalThis.fetch = originalFetch;
});

describe("Offline Auditor Engine & 5 Cheat Injections", () => {
  it("passes honest baseline with exact wei conservation and Poseidon tri-check", () => {
    expect(sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const world = createSampleAuditWorld();
    const report = reconcileOffline(DEFAULT_PAYROLL_CSV, world);
    expect(report.status).toBe("PASS");
    expect(report.networkCallsToHinkal).toBe(0);
    expect(report.reasons).toEqual([]);
    expect(report.lines.every((l) => l.verdict === "PASS")).toBe(true);
    expect(report.conservation.difference).toBe(0n);
    const priv1 = report.lines.find((l) => l.lineId === "PAY-01")!;
    expect(priv1.triCheck?.matched).toBe(true);
    expect(priv1.triCheck?.calldataCommitment).toBe(priv1.triCheck?.recomputedCommitment);
    expect(priv1.triCheck?.decryptedCommitment).toBe(priv1.triCheck?.recomputedCommitment);
    expect(report.reportHash).toMatch(/^[0-9a-f]{64}$/);
  });

  const cheatCases: { id: CheatId; lineId?: string; pattern: RegExp }[] = [
    { id: "missing_payout", lineId: "PAY-03", pattern: /NOT_PAID/ },
    { id: "duplicate_payment", lineId: "PAY-03", pattern: /DUPLICATE_PAYMENT/ },
    { id: "tampered_amount", lineId: "PAY-04", pattern: /AMOUNT_MISMATCH/ },
    { id: "swapped_private_recipient", lineId: "PAY-02", pattern: /RECIPIENT_MISMATCH/ },
    { id: "unlisted_outflow", pattern: /UNLISTED_OUTFLOW/ },
  ];

  for (const tc of cheatCases) {
    it(`cheat injection [${tc.id}] strictly returns FAIL with diagnostic`, () => {
      const world = applyCheatScenario(createSampleAuditWorld(), tc.id);
      const report = reconcileOffline(DEFAULT_PAYROLL_CSV, world);
      expect(report.status).toBe("FAIL");
      expect(report.reasons.join(" | ")).toMatch(tc.pattern);
      if (tc.lineId) {
        const target = report.lines.find((l) => l.lineId === tc.lineId)!;
        expect(target.verdict).toBe("FAIL");
        expect(target.reasons.join(" | ")).toMatch(tc.pattern);
      } else {
        expect(report.nonPayroll.length).toBeGreaterThan(0);
      }
    });
  }

  it("marks entire report INCOMPLETE when dual-RPC Merkle root check fails", () => {
    const world = createSampleAuditWorld();
    world.completeness.rootCheckOk = false;
    world.completeness.problems = ["rebuilt root != on-chain getRootHash()"];
    const report = reconcileOffline(DEFAULT_PAYROLL_CSV, world);
    expect(report.status).toBe("INCOMPLETE");
    expect(report.lines.every((l) => l.verdict === "INCOMPLETE")).toBe(true);
  });
});

describe("Merkle Root Evidence & Poseidon Tree Alignment", () => {
  it("computes Poseidon dynamic-height Merkle roots deterministically", () => {
    const r1 = computePoseidonMerkleRoot([5n, 6n, 7n]);
    const r2 = computePoseidonMerkleRoot([5n, 6n, 8n]);
    expect(r1).not.toBe(r2);
    expect(computePoseidonMerkleRoot([5n])).toBe(5n);
  });

  it("aligns 1,363-leaf BSC mainnet Merkle root (padded 64 hex) across both public RPC endpoints", () => {
    expect(MERKLE_ROOT_PROOF.totalLeaves).toBe(1363);
    expect(MERKLE_ROOT_PROOF.computedRoot).toMatch(/^0x[0-9a-f]{64}$/);
    expect(MERKLE_ROOT_PROOF.computedRoot).toBe(
      "0x0927888b767711fe268bdbbdb0e824477f56f3d4517b53bc101c436f24f82232",
    );
    expect(MERKLE_ROOT_PROOF.earlier1339Snapshot.root).toMatch(/^0x[0-9a-f]{64}$/);
    expect(MERKLE_ROOT_PROOF.endpoints).toHaveLength(2);
    for (const ep of MERKLE_ROOT_PROOF.endpoints) {
      expect(ep.onChainRoot).toBe(MERKLE_ROOT_PROOF.computedRoot);
      expect(ep.mIndexLeaves).toBe(1363);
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

describe("Role-Based 4-Tab UI Rendering & Interactive Workflows", () => {
  it("renders all 4 role tabs, verifies real BSC mainnet bundle + L001 slip + 5 cheats + self-red-flagging firewall with zero HTTP calls", () => {
    render(<App />);

    // Tab 01: Auditor — defaults to real 2026-12-18 BSC mainnet 3-tier raw-receipt verification
    expect(screen.getByTestId("zero-hinkal-badge")).toHaveTextContent(/Zero calls to api\.hinkal\.io \/ enclave/i);
    expect(screen.getByTestId("tier1-status")).toHaveTextContent(/BROWSER CRYPTO VERIFIED/i);
    expect(screen.getByTestId("tier2-status")).toHaveTextContent(/4 BSC MAINNET ANCHORS/i);
    expect(screen.getByTestId("tier3-status")).toHaveTextContent(/ATTESTED_BY_CLI_AUDITOR/i);
    expect(screen.getByTestId("mainnet-line-L001")).toBeInTheDocument();
    expect(screen.getByTestId("mainnet-line-L002")).toBeInTheDocument();

    // Switch to 5-Cheat Tamper Lab and verify all 5 cheat injections return FAIL
    fireEvent.click(screen.getByTestId("mode-tamper-lab"));
    expect(screen.getByTestId("audit-verdict")).toHaveTextContent("PASS");
    const uiCheats: { id: CheatId; lineId?: string }[] = [
      { id: "missing_payout", lineId: "PAY-03" },
      { id: "duplicate_payment", lineId: "PAY-03" },
      { id: "tampered_amount", lineId: "PAY-04" },
      { id: "swapped_private_recipient", lineId: "PAY-02" },
      { id: "unlisted_outflow" },
    ];
    for (const c of uiCheats) {
      fireEvent.click(screen.getByTestId(`cheat-${c.id}`));
      expect(screen.getByTestId("audit-verdict")).toHaveTextContent("FAIL");
      if (c.lineId) {
        expect(screen.getByTestId(`line-verdict-${c.lineId}`)).toHaveTextContent("FAIL");
      }
    }

    // Tab 02: Contractor — Real BSC Mainnet L001 Proof of Payment + v2 padded + tamper detection
    fireEvent.click(screen.getByRole("tab", { name: /Contractor/i }));
    expect(screen.getByTestId("slip-verdict")).toHaveTextContent(/VERIFIED ON-CHAIN PRIVATE PAYMENT/i);
    fireEvent.click(screen.getByTestId("slip-tamper-tamper_amount"));
    expect(screen.getByTestId("slip-verdict")).toHaveTextContent(/PROOF FAILED/i);
    fireEvent.click(screen.getByTestId("slip-preset-v2"));
    expect(screen.getByTestId("slip-verdict")).toHaveTextContent(/VERIFIED ON-CHAIN PRIVATE PAYMENT/i);

    // Tab 03: Payer — Completed Mainnet Proof banner (no PENDING_LIVE_MAINNET_RUN) + Firewall self-red-flag + Guardrails
    fireEvent.click(screen.getByRole("tab", { name: /Payer/i }));
    expect(screen.getByTestId("mainnet-proof-completed-banner")).toHaveTextContent(/COMPLETED_AND_RECONCILED/i);
    expect(screen.queryByText(/PENDING_LIVE_MAINNET_RUN/i)).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("firewall-audit-own-demo"));
    expect(screen.getByTestId("firewall-high-count")).toHaveTextContent(/HIGH: [45]/);
    expect(screen.getByTestId("planner-status")).toHaveTextContent("PRE-FLIGHT OK");
    fireEvent.click(screen.getByTestId("trigger-utxo-guard"));
    expect(screen.getByTestId("planner-status")).toHaveTextContent("BLOCKED BY GUARDRAIL");
    fireEvent.click(screen.getByTestId("crash-crash_before_send"));
    expect(screen.getByTestId("recovery-state-badge")).toHaveTextContent("STATE: UNKNOWN");

    // Tab 04: Public & Evidence — Visibility matrix + Shallow-Pool empirical table + Stryker + Evidence
    fireEvent.click(screen.getByRole("tab", { name: /Public/i }));
    expect(screen.getByTestId("visibility-matrix")).toBeInTheDocument();
    expect(screen.getAllByText(/10,052/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/992/).length).toBeGreaterThanOrEqual(1);
    fireEvent.click(screen.getByTestId("actor-hinkal-enclave"));
    expect(screen.getByTestId("actor-summary")).toHaveTextContent(/ENCLAVE_PUBKEY/i);
    expect(screen.getByTestId("mutation-score-badge")).toHaveTextContent("STRYKER 94.86%");
    expect(screen.getByTestId("evidence-count")).toHaveTextContent(String(EVIDENCE_ITEMS.length));
    expect(screen.getByText(/226 \/ 226/)).toBeInTheDocument();

    // Keyboard tab navigation (ArrowLeft from Public returns to Payer)
    fireEvent.keyDown(screen.getByRole("tab", { name: /Public/i }), { key: "ArrowLeft" });
    expect(screen.getByRole("tab", { name: /Payer/i })).toHaveAttribute("aria-selected", "true");

    // Unified brand repository link (sidecoo/veilroll)
    expect(screen.getByTestId("repo-link")).toHaveAttribute("href", "https://github.com/sidecoo/veilroll");
    expect(screen.getByTestId("repo-link-header")).toHaveAttribute("href", "https://github.com/sidecoo/veilroll");

    // Zero outbound network requests across the entire session
    expect(fetchCalls).toEqual([]);
    cleanup();
  });
});

describe("Security, Zero-CDN, Zero-AI-Footprint & Evidence Ref Integrity", () => {
  it("contains root MIT LICENSE, zero external CDNs, strict CSP, and zero AI-attribution copy", () => {
    expect(existsSync(path.join(REPO_ROOT, "LICENSE"))).toBe(true);
    expect(readFileSync(path.join(REPO_ROOT, "LICENSE"), "utf8")).toContain("MIT License");
    const html = readFileSync(path.join(WEB_ROOT, "index.html"), "utf8");
    const headers = readFileSync(path.join(WEB_ROOT, "public/_headers"), "utf8");
    expect(html).toContain("connect-src 'none'");
    expect(html).toContain("object-src 'none'");
    expect(headers).toContain("frame-ancestors 'none'");
    expect(headers).toContain("X-Content-Type-Options: nosniff");

    const scanFiles: string[] = [
      path.join(WEB_ROOT, "index.html"),
      path.join(WEB_ROOT, "src/styles.css"),
      path.join(WEB_ROOT, "src/App.tsx"),
      ...readdirSync(path.join(WEB_ROOT, "src/components")).map((f) => path.join(WEB_ROOT, "src/components", f)),
      ...readdirSync(path.join(WEB_ROOT, "src/lib")).map((f) => path.join(WEB_ROOT, "src/lib", f)),
    ];

    const forbiddenCdn = /fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr|unpkg\.com|cdnjs\.cloudflare|googletagmanager/i;
    const forbiddenAi = /Co-Authored-By:|generated by (claude|gpt|gemini|ai)|built with (claude|chatgpt|ai)/i;
    const forbiddenCryptoDup = /\bposeidon4\s*\(|keccak256\s*\(\s*coder\.encode\s*\(/;
    const forbiddenXss = /dangerouslySetInnerHTML/;

    for (const file of scanFiles) {
      const content = readFileSync(file, "utf8");
      expect(content, file).not.toMatch(forbiddenCdn);
      expect(content, file).not.toMatch(forbiddenAi);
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
