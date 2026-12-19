#!/usr/bin/env node
/**
 * Reproducible offline CLI auditor attestation signer for exported AuditBundleV2 files (C1).
 *
 * Separation of privilege:
 * - `audit-live.ts` holds ONLY read-only viewing keys and never loads any signing key.
 * - `sign-bundle.ts` holds ONLY the auditor's EIP-191 attestation key (separate from the payer wallet)
 *   and never touches viewing keys, payer keys, or the network.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { Wallet } from "ethers";
import {
  buildAuditorAttestationMessage,
  computeBundleSha256,
  parseAuditBundleJson,
  verifyAuditBundle,
  type AuditorAttestationFields,
} from "@veilroll/core/src/index.js";

const args = process.argv.slice(2);

function opt(name: string): string | undefined {
  const flag = `--${name}`;
  const i = args.indexOf(flag);
  if (i < 0) return undefined;
  const val = args[i + 1];
  if (val === undefined || val.startsWith("--")) {
    throw new Error(`flag ${flag} requires a value`);
  }
  return val;
}

function redactSecret(text: string, secretHex: string): string {
  const bare = secretHex.replace(/^0x/i, "").toLowerCase();
  return text
    .split(secretHex).join("[REDACTED]")
    .split(bare).join("[REDACTED]")
    .split("0x" + bare).join("[REDACTED]");
}

async function main(): Promise<void> {
  if (args.includes("--help") || args.includes("-h")) {
    console.log(
      [
        "Usage: npm run sign:bundle -w packages/audit -- \\",
        "  --bundle <in.veilroll-audit.json> \\",
        "  --auditor-key-file <path-to-32-byte-hex-key> \\",
        "  --out <signed.veilroll-audit.json> \\",
        "  [--root-check-ok] [--root-check-block <n>]",
      ].join("\n"),
    );
    return;
  }

  const bundlePath = opt("bundle");
  const keyFile = opt("auditor-key-file");
  const outPath = opt("out");
  if (!bundlePath || !keyFile || !outPath) {
    throw new Error("--bundle, --auditor-key-file, and --out are required");
  }

  const rawKey = readFileSync(keyFile, "utf8").trim();
  if (!/^(0x)?[0-9a-fA-F]{64}$/.test(rawKey)) {
    throw new Error("auditor key file must contain a 32-byte hex private key");
  }
  const keyHex = rawKey.startsWith("0x") ? rawKey : `0x${rawKey}`;

  try {
    const bundle = parseAuditBundleJson(readFileSync(bundlePath, "utf8"));
    if (!bundle.cliReport) {
      throw new Error("bundle must contain cliReport before signing an auditor attestation");
    }
    const wallet = new Wallet(keyHex);
    const bundleSha256 = computeBundleSha256(bundle);
    const blockHashes = bundle.rpcRecords.map((r) => r.blockHeader.hash.toLowerCase());
    const rootCheckOk = args.includes("--root-check-ok");
    const rootCheckBlockRaw = opt("root-check-block");
    const rootCheckBlock = rootCheckBlockRaw ? Number(rootCheckBlockRaw) : null;
    if (rootCheckBlock !== null && (!Number.isInteger(rootCheckBlock) || rootCheckBlock <= 0)) {
      throw new Error("invalid --root-check-block");
    }

    const fields: AuditorAttestationFields = {
      chainId: bundle.chainId,
      hinkalContract: bundle.hinkalContract,
      period: bundle.auditEnvelope.fields.period,
      payerAddress: bundle.auditEnvelope.fields.payerAddress,
      auditorAddress: wallet.address,
      reportHash: bundle.cliReport.reportHash.toLowerCase(),
      bundleSha256,
      fromBlock: bundle.cliReport.coverage?.fromBlock ?? 0,
      toBlock: bundle.cliReport.coverage?.toBlock ?? 0,
      blockHashes,
      rootCheckOk,
      rootCheckBlock,
      hinkalApiCalls: 0,
    };
    const signature = await wallet.signMessage(buildAuditorAttestationMessage(fields));
    const signed = { ...bundle, auditorAttestation: { fields, signature } };

    // Self-verify offline using shared @veilroll/core before writing output
    const check = verifyAuditBundle(signed, "third-party-imported");
    if (!check.tier1BrowserCrypto.ok || check.tier3ViewingKeyBoundary.status !== "ATTESTED_BY_CLI_AUDITOR") {
      throw new Error(
        `signed bundle failed self-verification: t1=${check.tier1BrowserCrypto.problems.join("; ")} t3=${check.tier3ViewingKeyBoundary.problems.join("; ")}`,
      );
    }

    const serialized = redactSecret(JSON.stringify(signed, null, 2), keyHex);
    writeFileSync(outPath, serialized + "\n", "utf8");
    console.log(
      JSON.stringify(
        {
          ok: true,
          auditorAddress: wallet.address,
          bundleSha256,
          reportHash: fields.reportHash,
          rootCheckOk,
          rootCheckBlock,
          outPath,
        },
        null,
        2,
      ),
    );
  } catch (e) {
    console.error(redactSecret((e as Error).message, keyHex));
    process.exit(1);
  }
}

main();
