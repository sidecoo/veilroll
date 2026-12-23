#!/usr/bin/env node
/**
 * Offline EIP-191 Corporate Legal Entity Delegation Certificate Signer.
 *
 * Signs a `veilroll/v3/corporate-delegation` certificate using a dedicated corporate treasury key file
 * (completely separate from single-period payer keys and zero-key audit-live.ts) binding a disposable
 * single-period payer EOA to a long-term corporate / DAO legal identity without exposing treasury
 * history on-chain.
 *
 * Usage:
 *   VEILROLL_TREASURY_KEY_FILE=/path/to/treasury.key npx tsx packages/audit/scripts/sign-delegation.ts \
 *     --entity-id "acme-protocol-dao" \
 *     --legal-name "Acme Protocol Foundation" \
 *     --payer 0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8 \
 *     --period 2026-12-18-mainnet-proof \
 *     --max-budget-wei 5000000000000000000 \
 *     --valid-days 30 \
 *     --out delegation.json
 */
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { Wallet, getAddress, isAddress } from "ethers";
import {
  CORPORATE_DELEGATION_SCHEMA,
  HINKAL_BSC,
  USDT_BSC,
  buildCorporateDelegationMessage,
  verifyCorporateDelegation,
  type CorporateDelegationCert,
} from "@veilroll/core/src/index.js";

const argv = process.argv.slice(2);
function opt(name: string): string | undefined {
  const flag = `--${name}`;
  const i = argv.indexOf(flag);
  if (i < 0) return undefined;
  const val = argv[i + 1];
  if (val === undefined || val.startsWith("--")) throw new Error(`flag ${flag} requires a value`);
  return val;
}

async function main(): Promise<void> {
  if (argv.includes("--help") || argv.includes("-h")) {
    console.log(
      "Usage: VEILROLL_TREASURY_KEY_FILE=<file> npx tsx packages/audit/scripts/sign-delegation.ts --entity-id <id> --legal-name <name> --payer <0x...> --period <period> --max-budget-wei <wei> [--valid-days 30] [--out file.json]",
    );
    return;
  }

  const keyFile = process.env.VEILROLL_TREASURY_KEY_FILE;
  if (!keyFile) throw new Error("VEILROLL_TREASURY_KEY_FILE env var is required");
  const rawKey = readFileSync(keyFile, "utf8").trim();
  if (!/^(0x)?[0-9a-fA-F]{64}$/.test(rawKey)) {
    throw new Error("VEILROLL_TREASURY_KEY_FILE must contain one 32-byte hex private key");
  }
  const wallet = new Wallet(rawKey.startsWith("0x") ? rawKey : `0x${rawKey}`);

  const entityId = opt("entity-id");
  const legalName = opt("legal-name");
  const payer = opt("payer");
  const period = opt("period");
  const maxBudgetWei = opt("max-budget-wei");
  const validDays = Number(opt("valid-days") ?? "30");
  const chainId = Number(opt("chain-id") ?? "56");
  const hinkalContract = opt("hinkal") ?? HINKAL_BSC;
  const token = opt("token") ?? USDT_BSC;
  const outPath = opt("out");

  if (!entityId || !legalName || !payer || !period || !maxBudgetWei) {
    throw new Error("required flags: --entity-id, --legal-name, --payer, --period, --max-budget-wei");
  }
  if (!isAddress(payer)) throw new Error("--payer must be a valid EVM address");
  if (!Number.isFinite(validDays) || validDays <= 0 || validDays > 365) {
    throw new Error("--valid-days must be between 1 and 365");
  }

  const issuedAt = Math.floor(Date.now() / 1000);
  const expiresAt = issuedAt + Math.round(validDays * 86400);
  const fields = {
    chainId,
    hinkalContract: getAddress(hinkalContract.toLowerCase()),
    entityId,
    legalName,
    treasuryAddress: wallet.address,
    period,
    ephemeralPayerAddress: getAddress(payer.toLowerCase()),
    token: getAddress(token.toLowerCase()),
    maxBudgetWei,
    issuedAt,
    expiresAt,
    nonce: `0x${randomBytes(32).toString("hex")}`,
  };

  const signature = await wallet.signMessage(buildCorporateDelegationMessage(fields));
  const cert: CorporateDelegationCert = {
    schema: CORPORATE_DELEGATION_SCHEMA,
    fields,
    signature,
  };

  const check = verifyCorporateDelegation({
    cert,
    expectedPayerAddress: fields.ephemeralPayerAddress,
    expectedTreasuryAddress: wallet.address,
    expectedPeriod: period,
    expectedChainId: chainId,
    expectedHinkalContract: fields.hinkalContract,
    atTimestampSec: issuedAt,
  });
  if (!check.ok) throw new Error(`self-verification failed: ${check.problems.join("; ")}`);

  const rendered = JSON.stringify(cert, null, 2) + "\n";
  if (outPath) {
    writeFileSync(outPath, rendered, "utf8");
    console.log(JSON.stringify({ ok: true, outPath, treasuryAddress: wallet.address, ephemeralPayerAddress: fields.ephemeralPayerAddress }));
  } else {
    process.stdout.write(rendered);
  }
}

main().catch((e) => {
  console.error((e as Error).message);
  process.exit(1);
});
