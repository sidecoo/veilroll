#!/usr/bin/env node
// usage: tsx src/cli.ts <plan|dry-run|live|confirm> --config settings.json [--ephemeral] [--step kind:id --decision resend|paid --note "..." [--tx 0x..]]
// Key handling: live reads the private key from the file named by VEILROLL_KEY_FILE only after armed/limits/envelope checks pass.
import { readFileSync } from "node:fs";
import { JsonRpcProvider, Wallet } from "ethers";
import { parseSpendingPublicKey } from "@veilroll/audit/src/decrypt.js";
import { parseManifestCsv, verifyAuditEnvelope, type AuditFields } from "@veilroll/audit/src/manifest.js";
import { createChainReader, createChainView, readOnChainDecimals } from "./chain.js";
import { loadConfig } from "./config.js";
import { FileJournal } from "./journal.js";
import { redactError, redactSecrets } from "./redact.js";
import { assertArmed, checkLimits, dryRun, plan, recordHuman, runLive } from "./runner.js";
import { createSdkAdapter, type SdkHandle } from "./sdk-adapter.js";
import type { StepKind } from "./types.js";

const args = process.argv.slice(2);
const cmd = args[0];

/** Strict flag reader that refuses swallowed flags (e.g. `--note --tx 0x123`, VR-13.3). */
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

const json = (v: unknown): string => JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x), 2);
const loadedSecrets: string[] = [];

function keyFromFile(): string {
  const p = process.env.VEILROLL_KEY_FILE;
  if (!p) throw new Error("VEILROLL_KEY_FILE is not set");
  const k = readFileSync(p, "utf8").trim();
  if (!/^(0x)?[0-9a-fA-F]{64}$/.test(k)) throw new Error("key file must hold one 32-byte hex key");
  const norm = k.startsWith("0x") ? k : "0x" + k;
  loadedSecrets.push(norm);
  return norm;
}

function parseBigMap(m: Record<string, string>): Record<string, bigint> {
  return Object.fromEntries(Object.entries(m).map(([k, v]) => [k, BigInt(v)]));
}

async function main(): Promise<void> {
  const cfgPath = opt("config");
  if (!cmd || !cfgPath) throw new Error("usage: cli <plan|dry-run|live|confirm> --config settings.json");
  const cfg = loadConfig(cfgPath);
  const configuredDecimals = cfg.tokenDecimals ?? 18;
  const lines = parseManifestCsv(readFileSync(cfg.manifestPath, "utf8"), { [cfg.token]: configuredDecimals });
  const journal = new FileJournal(cfg.journalPath);

  // Verify signed audit envelope when configured (VR-08).
  if (cfg.auditEnvelopePath) {
    const rawEnv = JSON.parse(readFileSync(cfg.auditEnvelopePath, "utf8")) as {
      fields: Omit<AuditFields, "total" | "depositPlan"> & { total: Record<string, string>; depositPlan: Record<string, string> };
      signature: string;
    };
    const fields: AuditFields = {
      ...rawEnv.fields,
      total: parseBigMap(rawEnv.fields.total),
      depositPlan: parseBigMap(rawEnv.fields.depositPlan),
    };
    const ver = verifyAuditEnvelope({ lines, fields, signature: rawEnv.signature });
    if (!ver.ok) throw new Error(`audit envelope verification failed: ${ver.problems.join("; ")}`);
  }

  if (cmd === "plan") return void console.log(json(plan(cfg, lines)));

  if (cmd === "confirm") {
    const [kind, ...rest] = (opt("step") ?? "").split(":");
    const decision = opt("decision");
    if ((kind !== "deposit" && kind !== "line" && kind !== "refund") || rest.length === 0 || (decision !== "resend" && decision !== "paid")) {
      throw new Error("--step <deposit|line|refund>:<id> --decision resend|paid --note ... required");
    }
    recordHuman(journal, { kind: kind as StepKind, id: rest.join(":") }, decision, opt("note") ?? "", opt("tx"));
    return void console.log("recorded");
  }

  // Cross-check configured tokenDecimals against on-chain ERC-20 decimals() before dry-run or live (VR-08).
  const onChainDecimals = await readOnChainDecimals({ rpcUrls: cfg.rpcUrls, token: cfg.token });
  if (onChainDecimals !== configuredDecimals) {
    throw new Error(`configured tokenDecimals (${configuredDecimals}) does not match on-chain decimals() (${onChainDecimals}) for ${cfg.token}`);
  }

  const provider = new JsonRpcProvider(cfg.rpcUrls[0], cfg.chainId);
  if (cmd === "dry-run") {
    // Dry-run never signs or broadcasts transactions (note: SDK init signs an identity-derivation message in memory).
    const wallet = process.env.VEILROLL_KEY_FILE
      ? new Wallet(keyFromFile(), provider)
      : args.includes("--ephemeral")
        ? Wallet.createRandom().connect(provider)
        : null;
    if (!wallet) throw new Error("dry-run needs VEILROLL_KEY_FILE or --ephemeral");
    loadedSecrets.push(wallet.privateKey);
    const h = await createSdkAdapter(wallet, cfg);
    loadedSecrets.push(h.nullifyingKey, ...h.extraSecrets);
    try {
      const { buildDepositTx, payerAddress } = h.adapter; // only these two members are handed on
      return void console.log(redactSecrets(json(await dryRun(cfg, lines, { buildDepositTx, payerAddress })), loadedSecrets));
    } finally {
      h.dispose();
    }
  }

  if (cmd === "live") {
    // Gate & limits BEFORE loading any private key or initialising the SDK (VR-08).
    assertArmed(cfg);
    checkLimits(cfg, lines);

    let handle: SdkHandle | undefined;
    const ensureSdk = async (): Promise<SdkHandle> => {
      if (!handle) {
        const wallet = new Wallet(keyFromFile(), provider);
        loadedSecrets.push(wallet.privateKey);
        handle = await createSdkAdapter(wallet, cfg);
        loadedSecrets.push(handle.nullifyingKey, ...handle.extraSecrets);
      }
      return handle;
    };

    // If VEILROLL_VIEWING_KEY is supplied, chain classification runs read-only and the spending key is never touched if blocked.
    const envViewingKey = process.env.VEILROLL_VIEWING_KEY?.trim();
    if (envViewingKey) loadedSecrets.push(envViewingKey);
    const envSpendingPubKey = process.env.VEILROLL_SPENDING_PUBKEY?.trim()
      ? parseSpendingPublicKey(process.env.VEILROLL_SPENDING_PUBKEY.trim())
      : undefined;

    try {
      const sdkInit = envViewingKey ? undefined : await ensureSdk();
      const nullifyingKey = envViewingKey || sdkInit!.nullifyingKey;
      const spendingPublicKey = envSpendingPubKey ?? sdkInit?.spendingPublicKey;
      const view = createChainView({ cfg, nullifyingKey, ...(spendingPublicKey ? { spendingPublicKey } : {}) });
      const chain = createChainReader({ rpcUrls: cfg.rpcUrls, chainId: cfg.chainId });
      const report = await runLive({
        cfg,
        lines,
        journal,
        view,
        chain,
        makeAdapter: async () => (await ensureSdk()).adapter,
      });
      return void console.log(redactSecrets(json(report), loadedSecrets));
    } finally {
      handle?.dispose();
    }
  }
  throw new Error(`unknown command ${cmd}`);
}

main().catch((e) => {
  const red = redactError(e, loadedSecrets);
  console.error(red.message);
  process.exit(1);
});
