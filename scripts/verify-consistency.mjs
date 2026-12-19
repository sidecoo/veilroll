#!/usr/bin/env node
/**
 * Cross-file consistency, security-header, secret-canary, and invariant verification script.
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

// 1. Built web artifact _headers & strict CSP check
const distHeadersPath = path.join(ROOT, "apps", "web", "dist", "_headers");
if (!fs.existsSync(distHeadersPath)) {
  fail("dist/_headers exists", `Missing ${distHeadersPath} — run npm run build in apps/web first`);
} else {
  const hdr = fs.readFileSync(distHeadersPath, "utf8");
  if (hdr.includes("connect-src 'none'") && hdr.includes("X-Frame-Options: DENY")) {
    pass("dist/_headers contains strict CSP connect-src 'none' & X-Frame-Options: DENY");
  } else {
    fail("dist/_headers CSP", "Missing connect-src 'none' or X-Frame-Options: DENY");
  }
}

// 2. Built index.html has zero external script/stylesheet/CDN URLs
const distIndexPath = path.join(ROOT, "apps", "web", "dist", "index.html");
if (!fs.existsSync(distIndexPath)) {
  fail("dist/index.html exists", "Missing apps/web/dist/index.html");
} else {
  const html = fs.readFileSync(distIndexPath, "utf8");
  if (/https?:\/\//i.test(html)) {
    fail("dist/index.html zero external URLs", "Found external http(s) URL in built index.html");
  } else {
    pass("dist/index.html has zero external script/CDN URLs");
  }
}

// 3. Forbidden string scan across all repo source & docs
const forbiddenPatterns = [
  { name: "Legacy boowenchen/veilroll link", re: /boowenchen\/veilroll/i },
  { name: "AI attribution footer", re: /co-authored-by:\s*(claude|gpt|gemini|openai|anthropic)/i },
  { name: "AI generation credit", re: /generated (with|by) (claude|gpt|gemini|antigravity)/i },
  { name: "Private Windows drive path", re: /[A-Z]:\\(AI|Users)\\/ },
  { name: "Local secrets key path", re: /secrets\/period-2026-12-18/i },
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

// 4. Zero dangerouslySetInnerHTML and zero duplicate crypto in apps/web/src
const webSrcDir = path.join(ROOT, "apps", "web", "src");
const webSrcFiles = walkFiles(webSrcDir).filter((f) => {
  const rel = path.relative(webSrcDir, f).replace(/\\/g, "/");
  return !rel.startsWith("__tests__/") && (f.endsWith(".ts") || f.endsWith(".tsx"));
});
const dangerousHits = [];
const dupCryptoHits = [];
for (const f of webSrcFiles) {
  const rel = path.relative(ROOT, f).replace(/\\/g, "/");
  const text = fs.readFileSync(f, "utf8");
  if (text.includes("dangerouslySetInnerHTML")) dangerousHits.push(rel);
  if (/\bposeidon4\s*\(/.test(text) || /keccak256\s*\(\s*coder\.encode/.test(text)) {
    dupCryptoHits.push(rel);
  }
}
if (dangerousHits.length > 0) {
  fail("Zero dangerouslySetInnerHTML", `Found in: ${dangerousHits.join(", ")}`);
} else {
  pass("Zero dangerouslySetInnerHTML in apps/web/src");
}
if (dupCryptoHits.length > 0) {
  fail("Single-source-of-truth @veilroll/core", `Duplicate crypto in: ${dupCryptoHits.join(", ")}`);
} else {
  pass("Zero duplicate Poseidon4/Merkle crypto in apps/web/src (all via @veilroll/core)");
}

// 5. No unpadded 63-hex root hashes in key docs & web evidence
const rootCheckFiles = [
  "README.md",
  "THREAT-MODEL.md",
  "evidence.json",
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

// 6. evidence.json ref integrity (every non-tx path exists on disk)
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

// 7. Canary secret scan (if local secrets/ directory exists)
const canaries = [];
const keyFile = path.join(ROOT, "secrets", "period-2026-12-18.key");
if (fs.existsSync(keyFile)) {
  const raw = fs.readFileSync(keyFile, "utf8").trim().replace(/^0x/i, "");
  if (raw.length >= 32) {
    canaries.push({ label: "period-2026-12-18.key", val: raw.toLowerCase() });
    canaries.push({ label: "period-2026-12-18.key (dec)", val: BigInt("0x" + raw).toString() });
  }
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
    pass(`Secret canary scan passed (${canaries.length} local secrets verified absent from repo & dist)`);
  }
} else {
  pass("Secret canary scan skipped (no local secrets/ files present)");
}

// 8. Check README.md has candid relayer-fee caveat & unified 15/15 red-team count
const readmeText = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
if (readmeText.includes("25 bps") && readmeText.includes("15/15 findings fixed")) {
  pass("README.md includes candid relayer-fee estimation caveat & unified 15/15 red-team count");
} else {
  fail("README.md honesty & count alignment", "Missing '25 bps' caveat or '15/15 findings fixed'");
}

// Summary output
console.log("\n=== Veilroll Consistency & Invariant Verification ===");
for (const c of checks) {
  console.log(`${c.ok ? "PASS" : "FAIL"}  ${c.name}${c.detail ? ` — ${c.detail}` : ""}`);
}
console.log(`\nSummary: ${checks.filter((c) => c.ok).length}/${checks.length} checks passed.`);
if (errors.length > 0) {
  process.exit(1);
}
