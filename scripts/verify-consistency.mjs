#!/usr/bin/env node
/**
 * Single-source-of-truth cross-file consistency, security-header, secret-canary, and invariant verification script.
 * Fails closed (exit code 1) if any invariant is violated.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const errors = [];
const checks = [];

function pass(name) {
  checks.push({ ok: true, name });
}
function fail(name, detail) {
  checks.push({ ok: false, name, detail });
  errors.push(`${name}: ${detail}`);
}

const IGNORE_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "secrets",
  "reports",
  ".stryker-tmp",
  ".work",
]);

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

const TEXT_EXTS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".mjs",
  ".cjs",
  ".json",
  ".md",
  ".css",
  ".html",
  ".txt",
  ".yml",
  ".yaml",
]);

const allFiles = walkFiles(ROOT).filter((f) => {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  if (rel === "scripts/verify-consistency.mjs") return false;
  if (rel.endsWith("package-lock.json")) return false;
  const ext = path.extname(f).toLowerCase();
  return TEXT_EXTS.has(ext) || path.basename(f) === "_headers";
});

// 1. Built web artifact _headers & split dual-boundary CSP check + .gitignore secret guard
const gitignorePath = path.join(ROOT, ".gitignore");
if (!fs.existsSync(gitignorePath)) {
  fail(".gitignore exists", "Missing root .gitignore");
} else {
  const gi = fs.readFileSync(gitignorePath, "utf8");
  if (gi.includes("secrets/") && gi.includes("hinkalKeyValCache.json")) {
    pass(".gitignore protects secrets/ and hinkalKeyValCache.json");
  } else {
    fail(".gitignore secrets guard", "Missing secrets/ or hinkalKeyValCache.json in .gitignore");
  }
}

const distHeadersPath = path.join(ROOT, "apps", "web", "dist", "_headers");
if (!fs.existsSync(distHeadersPath)) {
  fail("dist/_headers exists", `Missing ${distHeadersPath} — run npm run build in apps/web first`);
} else {
  const hdr = fs.readFileSync(distHeadersPath, "utf8");
  const hasSplitDirective = hdr.includes("! Content-Security-Policy");
  const hasOfflineStrict = hdr.includes("/offline.html") && hdr.includes("connect-src 'none'");
  const hasPayAllowlist =
    hdr.includes("/pay") && hdr.includes("https://api.hinkal.io") && hdr.includes("https://raw.githubusercontent.com");
  const hasFrameDeny = hdr.includes("X-Frame-Options: DENY");
  if (hasSplitDirective && hasOfflineStrict && hasPayAllowlist && hasFrameDeny) {
    pass("dist/_headers contains split CSP (! Content-Security-Policy), strict /offline.html connect-src 'none', allowlisted /pay (Hinkal + upstream Sigstore raw), & X-Frame-Options: DENY");
  } else {
    fail("dist/_headers split CSP", "Missing ! Content-Security-Policy, /offline.html connect-src 'none', /pay allowlist, or X-Frame-Options: DENY");
  }
}

// 2. Built multi-entry HTML files (index.html, pay/index.html, offline.html) have zero external script/CDN URLs & offline.html enforces connect-src 'none'
for (const relHtml of ["index.html", "pay/index.html", "offline.html"]) {
  const fullHtml = path.join(ROOT, "apps", "web", "dist", ...relHtml.split("/"));
  if (!fs.existsSync(fullHtml)) {
    fail(`dist/${relHtml} exists`, `Missing ${fullHtml}`);
  } else {
    const html = fs.readFileSync(fullHtml, "utf8");
    if (/https?:\/\//i.test(html)) {
      fail(`dist/${relHtml} zero external URLs`, `Found external http(s) URL in built ${relHtml}`);
    } else if (html.includes("vendor-hinkal-live")) {
      fail(`dist/${relHtml} lazy SDK isolation`, `Static reference to vendor-hinkal-live found in built ${relHtml}`);
    } else if (relHtml === "offline.html" && !html.includes("connect-src 'none'")) {
      fail("dist/offline.html meta CSP", "Missing connect-src 'none' in built offline.html");
    } else {
      pass(`dist/${relHtml} exists with zero external CDN URLs, zero static Hinkal SDK preload${relHtml === "offline.html" ? ", and connect-src 'none'" : ""}`);
    }
  }
}

const distAssetsDir = path.join(ROOT, "apps", "web", "dist", "assets");
if (fs.existsSync(distAssetsDir)) {
  const offlineChunks = fs.readdirSync(distAssetsDir).filter((f) => f.startsWith("offline-") && f.endsWith(".js"));
  const badOfflineRefs = [];
  for (const chunk of offlineChunks) {
    const raw = fs.readFileSync(path.join(distAssetsDir, chunk), "utf8");
    if (/vendor-hinkal-live|hinkalBrowserClient|liveEnclaveClient|liveVerifyPayroll/i.test(raw)) {
      badOfflineRefs.push(chunk);
    }
  }
  if (offlineChunks.length === 0) {
    fail("dist offline chunk exists", "No offline-*.js chunk found in apps/web/dist/assets");
  } else if (badOfflineRefs.length > 0) {
    fail("dist offline chunk air-gap isolation", `Offline bundle references live SDK/network chunks: ${badOfflineRefs.join(", ")}`);
  } else {
    pass("dist offline chunk strictly isolated (zero vendor-hinkal-live / hinkalBrowserClient / liveEnclaveClient / liveVerifyPayroll refs)");
  }
}

// 2b. Verify dist/llms.txt exists and is plain text (NOT SPA HTML)
const distLlmsPath = path.join(ROOT, "apps", "web", "dist", "llms.txt");
if (!fs.existsSync(distLlmsPath)) {
  fail("dist/llms.txt exists", `Missing ${distLlmsPath}`);
} else {
  const llmsTxt = fs.readFileSync(distLlmsPath, "utf8");
  if (/<!doctype\s+html|<html\b/i.test(llmsTxt) || !llmsTxt.includes("# Veilroll")) {
    fail("dist/llms.txt plain text", "dist/llms.txt appears to be HTML or missing # Veilroll heading");
  } else {
    pass("dist/llms.txt exists as clean plain text (zero HTML SPA fallback)");
  }
}

// 3. Hygiene & private-path scan (both backslash AND forward-slash private paths + legacy repo/video link guard)
const forbiddenPatterns = [
  { name: "Legacy boowenchen/veilroll link", re: /boowenchen\/veilroll/i },
  { name: "Stale v4 demo video ID TC88PNAufYM", re: /TC88PNAufYM/ },
  { name: "Private Windows drive path", re: /[A-Z]:[\\/](AI|Users)[\\/]/ },
  { name: "Local secrets key path", re: /secrets\/(period|contractor)-2026-12-18/i },
];

for (const pat of forbiddenPatterns) {
  const hits = [];
  for (const f of allFiles) {
    const text = fs.readFileSync(f, "utf8");
    if (pat.re.test(text)) {
      hits.push(path.relative(ROOT, f).replace(/\\/g, "/"));
    }
  }
  if (hits.length > 0) {
    fail(pat.name, `Found in: ${hits.join(", ")}`);
  } else {
    pass(`Zero occurrences of: ${pat.name}`);
  }
}

// 4. Zero dangerouslySetInnerHTML, zero duplicate crypto, and zero duplicate reconcileOffline in apps/web/src
const webSrcDir = path.join(ROOT, "apps", "web", "src");
const webSrcFiles = walkFiles(webSrcDir).filter((f) => {
  const rel = path.relative(webSrcDir, f).replace(/\\/g, "/");
  return !rel.startsWith("__tests__/") && (f.endsWith(".ts") || f.endsWith(".tsx"));
});
const dangerousHits = [];
const dupCryptoHits = [];
const dupEngineHits = [];
for (const f of webSrcFiles) {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  const text = fs.readFileSync(f, "utf8");
  if (text.includes("dangerouslySetInnerHTML")) dangerousHits.push(rel);
  if (/\bposeidon4\s*\(/.test(text) || /keccak256\s*\(\s*coder\.encode/.test(text)) {
    dupCryptoHits.push(rel);
  }
  if (/export\s+function\s+reconcileOffline\b/.test(text)) {
    dupEngineHits.push(rel);
  }
}
if (dangerousHits.length > 0) fail("Zero dangerouslySetInnerHTML", `Found in: ${dangerousHits.join(", ")}`);
else pass("Zero dangerouslySetInnerHTML in apps/web/src");

if (dupCryptoHits.length > 0) fail("Single-source-of-truth @veilroll/core", `Duplicate crypto in: ${dupCryptoHits.join(", ")}`);
else pass("Zero duplicate Poseidon4/Merkle crypto in apps/web/src (all via @veilroll/core)");

if (dupEngineHits.length > 0) fail("Zero duplicate reconcileOffline engine", `Found in: ${dupEngineHits.join(", ")}`);
else pass("Zero duplicate simulated reconcileOffline engine in apps/web/src");

// 5. Ban well-known public dummy test keys (0x77..77 / 0x88..88) in mainnetProofBundle.ts
const mainnetBundlePath = path.join(ROOT, "apps", "web", "src", "data", "mainnetProofBundle.ts");
const mainnetBundleText = fs.readFileSync(mainnetBundlePath, "utf8").toLowerCase();
const bannedDummyAddrs = [
  "0xae72a48c1a36bd18af168541c53037965d26e4a8", // 0x77..77
  "0x62f98f46c989813f6e49e8999935a3058958f087", // 0x88..88
];
const dummyHits = bannedDummyAddrs.filter((a) => mainnetBundleText.includes(a));
if (dummyHits.length > 0) {
  fail("Zero dummy test keys in mainnetProofBundle.ts", `Found banned test-key address(es): ${dummyHits.join(", ")}`);
} else {
  pass("Zero dummy test-key signatures in apps/web/src/data/mainnetProofBundle.ts");
}

// 6. No unpadded 63-hex root hashes in key docs & web evidence
const rootCheckFiles = [
  "README.md",
  "THREAT-MODEL.md",
  "evidence.json",
  "docs/REDTEAM-REPORT.md",
  "packages/audit/README.md",
  "apps/web/src/data/verifiedEvidence.ts",
  "apps/web/src/data/mainnetProofBundle.ts",
];
const unpaddedHits = [];
for (const rel of rootCheckFiles) {
  const full = path.join(ROOT, rel);
  if (!fs.existsSync(full)) continue;
  const text = fs.readFileSync(full, "utf8");
  const matches = text.match(/0x[0-9a-fA-F]{63}(?![0-9a-fA-F])/g);
  if (matches && matches.length > 0) {
    unpaddedHits.push(`${rel}: ${matches.join(", ")}`);
  }
}
if (unpaddedHits.length > 0) {
  fail("64-hex padded root hashes", `Found 63-hex unpadded literal(s): ${unpaddedHits.join("; ")}`);
} else {
  pass("All 256-bit hex roots in docs & web data are strictly 64-hex padded");
}

// 7. evidence.json ref integrity + true single-source-of-truth cross-file number alignment (B4)
const evidencePath = path.join(ROOT, "evidence.json");
const evidence = JSON.parse(fs.readFileSync(evidencePath, "utf8"));
const missingRefs = [];
for (const item of evidence) {
  if (typeof item.ref !== "string") continue;
  if (item.ref.startsWith("0x")) continue;
  const target = path.join(ROOT, item.ref);
  if (!fs.existsSync(target)) missingRefs.push(item.ref);
}
if (missingRefs.length > 0) {
  fail("evidence.json path refs", `Missing on disk: ${missingRefs.join(", ")}`);
} else {
  pass(`All ${evidence.length} evidence.json entries valid and all local refs exist on disk`);
}

// Extract authoritative numbers from evidence.json and cross-verify against README.md, REDTEAM-REPORT.md, and verifiedEvidence.ts
const parseTestCount = (pkgName) => {
  const entry = evidence.find((e) => e.kind === "test" && typeof e.what === "string" && e.what.includes(pkgName));
  if (!entry) return null;
  const m = entry.what.match(/(\d+)\/\1 tests passing/);
  return m ? Number(m[1]) : null;
};
const evCore = parseTestCount("@veilroll/core");
const evAudit = parseTestCount("@veilroll/audit");
const evRunner = parseTestCount("@veilroll/runner");
const evMcp = parseTestCount("@veilroll/mcp");
const evWeb = parseTestCount("@veilroll/web");

const readmeText = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
const redteamText = fs.readFileSync(path.join(ROOT, "docs", "REDTEAM-REPORT.md"), "utf8");
const threatText = fs.readFileSync(path.join(ROOT, "THREAT-MODEL.md"), "utf8");
const verifiedEvText = fs.readFileSync(path.join(ROOT, "apps", "web", "src", "data", "verifiedEvidence.ts"), "utf8");

if ([evCore, evAudit, evRunner, evMcp, evWeb].some((n) => n === null)) {
  fail("evidence.json test counts parse", `Missing package test count(s): core=${evCore}, audit=${evAudit}, runner=${evRunner}, mcp=${evMcp}, web=${evWeb}`);
} else {
  const evBackend = evCore + evAudit + evRunner + evMcp;
  const evTotal = evBackend + evWeb;
  const mismatches = [];
  if (!readmeText.includes(`${evTotal} / ${evTotal} Passing`)) mismatches.push(`README missing "${evTotal} / ${evTotal} Passing"`);
  if (!readmeText.includes(`**${evCore} / ${evCore}**`)) mismatches.push(`README missing core ${evCore}/${evCore}`);
  if (!readmeText.includes(`**${evAudit} / ${evAudit}**`)) mismatches.push(`README missing audit ${evAudit}/${evAudit}`);
  if (!readmeText.includes(`**${evRunner} / ${evRunner}**`)) mismatches.push(`README missing runner ${evRunner}/${evRunner}`);
  if (!readmeText.includes(`**${evMcp} / ${evMcp}**`)) mismatches.push(`README missing mcp ${evMcp}/${evMcp}`);
  if (!readmeText.includes(`**${evWeb} / ${evWeb}**`)) mismatches.push(`README missing web ${evWeb}/${evWeb}`);
  if (!redteamText.includes(`**${evTotal} / ${evTotal} passed**`)) mismatches.push(`REDTEAM-REPORT missing "${evTotal} / ${evTotal} passed"`);
  if (!verifiedEvText.includes(`backendTotal: ${evBackend}`)) mismatches.push(`verifiedEvidence.ts missing backendTotal: ${evBackend}`);
  if (mismatches.length > 0) {
    fail("Single-source test count alignment (evidence.json -> docs & web)", mismatches.join("; "));
  } else {
    pass(`Single-source test count alignment passed (${evCore}+${evAudit}+${evRunner}+${evMcp}+${evWeb} = ${evTotal} across evidence.json, README, REDTEAM-REPORT, verifiedEvidence)`);
  }
}

// Verify YouTube demo video ID alignment across README.md, verifiedEvidence.ts, and llms.txt
const expectedVideoId = "4pn6nsOD5uY";
const readmeVid = readmeText.match(/https:\/\/youtu\.be\/([A-Za-z0-9_-]+)/)?.[1] ?? null;
const webVid = verifiedEvText.match(/DEMO_VIDEO_URL\s*=\s*"https:\/\/youtu\.be\/([A-Za-z0-9_-]+)"/)?.[1] ?? null;
const llmsSrcText = fs.existsSync(path.join(ROOT, "apps", "web", "public", "llms.txt"))
  ? fs.readFileSync(path.join(ROOT, "apps", "web", "public", "llms.txt"), "utf8")
  : "";
const llmsVid = llmsSrcText.match(/https:\/\/youtu\.be\/([A-Za-z0-9_-]+)/)?.[1] ?? null;
if (readmeVid !== expectedVideoId || webVid !== expectedVideoId || llmsVid !== expectedVideoId) {
  fail(
    "YouTube demo video ID alignment",
    `Expected ${expectedVideoId} everywhere; got README=${readmeVid}, verifiedEvidence=${webVid}, llms.txt=${llmsVid}`,
  );
} else {
  pass(`YouTube demo video ID aligned (${expectedVideoId} across README.md, verifiedEvidence.ts, and llms.txt)`);
}

// Verify unified 1,586-leaf full-height root & reportHashes alignment across evidence.json, README, THREAT-MODEL, verifiedEvidence, and all 4 scope bundles
const fullHeightRootHash = "0x07eaa17ac441afbf32d96525ee1022675a0fcb4154467b12ebcff7275feba179";
const legacyRootHash = "0x0927888b767711fe268bdbbdb0e824477f56f3d4517b53bc101c436f24f82232";
const reportHash = "4aed045bc0ee2078fc265342d5a5cb25e7e0915e7af9ce65ec6efba032cf7f1c";
const waveC2ReportHash = "30302f07552f345e9ca1cf13514641e572a2b04ab2b6890ac3f9ff8dc4d574eb";
const scopeDReportHash = "1db748fa8e4ccf35d2d3f9313eb34be37ad6e0554dcd665e7a2cab1eebdcc042";
const rootAlignErrors = [];
if (!JSON.stringify(evidence).includes(fullHeightRootHash)) rootAlignErrors.push("evidence.json missing 1,586-leaf root");
if (!JSON.stringify(evidence).includes(legacyRootHash)) rootAlignErrors.push("evidence.json missing historical 1,363-leaf root");
if (!JSON.stringify(evidence).includes(reportHash)) rootAlignErrors.push("evidence.json missing Scope A reportHash");
if (!JSON.stringify(evidence).includes(scopeDReportHash)) rootAlignErrors.push("evidence.json missing Scope D reportHash");
if (!readmeText.includes(fullHeightRootHash)) rootAlignErrors.push("README.md missing 1,586-leaf root");
if (!readmeText.includes("4aed045b")) rootAlignErrors.push("README.md missing Scope A reportHash prefix");
if (!readmeText.includes("30302f07")) rootAlignErrors.push("README.md missing Scope C reportHash prefix");
if (!readmeText.includes("1db748fa")) rootAlignErrors.push("README.md missing Scope D reportHash prefix");
if (!threatText.includes(fullHeightRootHash)) rootAlignErrors.push("THREAT-MODEL.md missing 1,586-leaf root");
if (!threatText.includes("4aed045b")) rootAlignErrors.push("THREAT-MODEL.md missing Scope A reportHash prefix");
if (!threatText.includes("1db748fa")) rootAlignErrors.push("THREAT-MODEL.md missing Scope D reportHash prefix");
if (!verifiedEvText.includes(fullHeightRootHash)) rootAlignErrors.push("verifiedEvidence.ts missing 1,586-leaf root");
if (!verifiedEvText.includes(scopeDReportHash)) rootAlignErrors.push("verifiedEvidence.ts missing Scope D reportHash");
if (!mainnetBundleText.includes(legacyRootHash)) rootAlignErrors.push("mainnetProofBundle.ts missing historical 1,363-leaf root");
if (!mainnetBundleText.includes(reportHash)) rootAlignErrors.push("mainnetProofBundle.ts missing reportHash");
const waveC2BundlePath = path.join(ROOT, "apps", "web", "src", "data", "mainnetBatchPrivateRoutingBundle.ts");
if (!fs.existsSync(waveC2BundlePath) || !fs.readFileSync(waveC2BundlePath, "utf8").includes(waveC2ReportHash)) {
  rootAlignErrors.push("mainnetBatchPrivateRoutingBundle.ts missing Scope C reportHash");
}
const scopeDBundlePath = path.join(ROOT, "apps", "web", "src", "data", "mainnetBrowserShieldedBundle.ts");
if (!fs.existsSync(scopeDBundlePath) || !fs.readFileSync(scopeDBundlePath, "utf8").includes(scopeDReportHash)) {
  rootAlignErrors.push("mainnetBrowserShieldedBundle.ts missing Scope D reportHash");
}
if (rootAlignErrors.length > 0) {
  fail("1,586-leaf full-height root & reportHash cross-file alignment", rootAlignErrors.join("; "));
} else {
  pass("1,586-leaf full-height root & Scopes A/C/D reportHashes aligned across evidence.json, README, THREAT-MODEL, verifiedEvidence & bundles");
}

// Verify unified red-team count (23/23: 13 Gate-3 + 2 Gate-5 + 8 Gate-6) and valid firewall rule IDs in README
const firewallSrc = fs.readFileSync(path.join(ROOT, "packages", "core", "src", "firewall.ts"), "utf8");
const realCodes = new Set([...firewallSrc.matchAll(/code:\s*"([A-Z0-9_]+)"/g)].map((m) => m[1]));
const docRuleMentions = [...readmeText.matchAll(/`([A-Z]+_[A-Z0-9_]+)`/g)].map((m) => m[1]).filter((c) => !c.startsWith("VEILROLL_") && !c.startsWith("NODE_") && !c.startsWith("HTTPS_") && !c.startsWith("ENCLAVE_") && !c.startsWith("UNVERIFIED_"));
const bogusRuleIds = docRuleMentions.filter((c) => !realCodes.has(c));
if (bogusRuleIds.length > 0) {
  fail("README firewall rule IDs exist in packages/core/src/firewall.ts", `Unknown ID(s): ${bogusRuleIds.join(", ")}`);
} else {
  pass("All firewall rule IDs referenced in README.md match packages/core/src/firewall.ts");
}

if (readmeText.includes("23/23 findings fixed") && redteamText.includes("All 23 findings remediated") && threatText.includes("23/23 findings fixed")) {
  pass("Unified 23/23 red-team remediation count aligned across README, THREAT-MODEL, REDTEAM-REPORT");
} else {
  fail("Unified red-team count alignment", "Expected 23/23 across README.md, THREAT-MODEL.md, and docs/REDTEAM-REPORT.md");
}

// 8. Secret canary scan across ALL local secrets/ keys (period 12/18, contractor 12/18, period 12/31 v6, v6 contractors, auditor-attestation, viewing-keys)
const canaries = [];
const keyFiles = [
  { rel: "secrets/period-2026-12-18.key", label: "period-2026-12-18.key" },
  { rel: "secrets/contractor-2026-12-18.key", label: "contractor-2026-12-18.key" },
  { rel: "secrets/period-2026-12-31-v6.key", label: "period-2026-12-31-v6.key" },
  { rel: "secrets/live-run-2026-12-18/auditor-attestation.key", label: "auditor-attestation.key" },
];
for (const kf of keyFiles) {
  const full = path.join(ROOT, kf.rel);
  if (fs.existsSync(full)) {
    const raw = fs.readFileSync(full, "utf8").trim().replace(/^0x/i, "");
    if (raw.length >= 32) {
      canaries.push({ label: kf.label, val: raw.toLowerCase() });
      canaries.push({ label: `${kf.label} (dec)`, val: BigInt("0x" + raw).toString() });
    }
  }
}
const v6ContractorsFile = path.join(ROOT, "secrets", "v6-contractors-2026-12-31.json");
if (fs.existsSync(v6ContractorsFile)) {
  const rawC = JSON.parse(fs.readFileSync(v6ContractorsFile, "utf8"));
  const items = Array.isArray(rawC?.recipients) ? rawC.recipients : Array.isArray(rawC) ? rawC : [];
  items.forEach((entry, idx) => {
    for (const field of ["privateKey", "key", "secretKey"]) {
      if (typeof entry?.[field] === "string" && entry[field].length >= 32) {
        const bare = entry[field].trim().replace(/^0x/i, "").toLowerCase();
        canaries.push({ label: `v6-contractors[${idx}].${field}`, val: bare });
      }
    }
  });
}
const vkFile = path.join(ROOT, "secrets", "live-run-2026-12-18", "viewing-keys.json");
if (fs.existsSync(vkFile)) {
  const vk = JSON.parse(fs.readFileSync(vkFile, "utf8"));
  for (const field of ["nullifyingKey", "viewingKey", "privateKey"]) {
    if (typeof vk[field] === "string" && vk[field].length >= 20) {
      canaries.push({ label: `viewing-keys.${field}`, val: vk[field].toLowerCase().replace(/^0x/i, "") });
    }
  }
}
const scopeDPayerFile = path.join(ROOT, "secrets", "scope-d-2027-01-01.json");
if (fs.existsSync(scopeDPayerFile)) {
  const rawP = JSON.parse(fs.readFileSync(scopeDPayerFile, "utf8"));
  if (typeof rawP?.privateKey === "string" && rawP.privateKey.length >= 32) {
    const bare = rawP.privateKey.trim().replace(/^0x/i, "").toLowerCase();
    canaries.push({ label: "scope-d-2027-01-01.privateKey", val: bare });
    canaries.push({ label: "scope-d-2027-01-01.privateKey (dec)", val: BigInt("0x" + bare).toString() });
  }
}
const scopeDWalFile = path.join(ROOT, "secrets", "scope-d-2027-01-01-wal.json");
if (fs.existsSync(scopeDWalFile)) {
  const rawW = JSON.parse(fs.readFileSync(scopeDWalFile, "utf8"));
  if (typeof rawW?.payer?.nullifyingKey === "string" && rawW.payer.nullifyingKey.length >= 20) {
    const bareNk = rawW.payer.nullifyingKey.trim().replace(/^0x/i, "").toLowerCase();
    canaries.push({ label: "scope-d-wal.payer.nullifyingKey", val: bareNk });
  }
  const cList = Array.isArray(rawW?.contractors) ? rawW.contractors : [];
  cList.forEach((c, idx) => {
    for (const field of ["privateKey", "nullifyingKey"]) {
      if (typeof c?.[field] === "string" && c[field].length >= 20) {
        const bare = c[field].trim().replace(/^0x/i, "").toLowerCase();
        canaries.push({ label: `scope-d-wal.contractors[${idx}].${field}`, val: bare });
        if (field === "privateKey" && /^[0-9a-f]{64}$/.test(bare)) {
          canaries.push({ label: `scope-d-wal.contractors[${idx}].${field} (dec)`, val: BigInt("0x" + bare).toString() });
        }
      }
    }
  });
}
if (canaries.length > 0) {
  const scanFiles = [...allFiles];
  const distDir = path.join(ROOT, "apps", "web", "dist");
  if (fs.existsSync(distDir)) {
    for (const f of walkFiles(distDir)) scanFiles.push(f);
  }
  const leaked = [];
  for (const f of scanFiles) {
    const lower = fs.readFileSync(f, "utf8").toLowerCase();
    for (const c of canaries) {
      if (lower.includes(c.val)) {
        leaked.push(`${c.label} in ${path.relative(ROOT, f).replace(/\\/g, "/")}`);
      }
    }
  }
  if (leaked.length > 0) {
    fail("Secret canary scan", `LEAKED: ${leaked.join(", ")}`);
  } else {
    pass(`Secret canary scan passed (${canaries.length} local secret variants verified absent from repo & dist)`);
  }
} else {
  pass("Secret canary scan skipped (no local secrets/ files present)");
}

// Summary output
console.log("\n=== Veilroll Single-Source Consistency & Invariant Verification ===");
for (const c of checks) {
  console.log(`${c.ok ? "PASS" : "FAIL"}  ${c.name}${c.detail ? ` — ${c.detail}` : ""}`);
}
console.log(`\nSummary: ${checks.filter((c) => c.ok).length}/${checks.length} checks passed.`);
if (errors.length > 0) {
  process.exit(1);
}
