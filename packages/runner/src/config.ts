import { readFileSync } from "node:fs";
import { getAddress, isAddress } from "ethers";
import type { RunnerConfig } from "./types.js";

export class ConfigError extends Error {}

const big = (v: unknown, name: string, allowZero = false): bigint => {
  if (typeof v !== "string" || !/^\d+$/.test(v)) throw new ConfigError(`${name} must be a decimal string of smallest units`);
  const n = BigInt(v);
  if (n === 0n && !allowZero) throw new ConfigError(`${name} must be > 0`);
  return n;
};
const int = (v: unknown, name: string, min = 0): number => {
  if (typeof v !== "number" || !Number.isInteger(v) || v < min) throw new ConfigError(`${name} must be an integer >= ${min}`);
  return v;
};
const str = (v: unknown, name: string): string => {
  if (typeof v !== "string" || v.length === 0) throw new ConfigError(`${name} must be a non-empty string`);
  return v;
};
const addr = (v: unknown, name: string): string => {
  if (typeof v !== "string" || !isAddress(v)) throw new ConfigError(`${name} must be an EVM address`);
  return getAddress(v.toLowerCase());
};

/** Validates a parsed settings object. Unknown keys are rejected so a typo cannot silently drop a cap. */
export function parseConfig(raw: unknown): RunnerConfig {
  if (!raw || typeof raw !== "object") throw new ConfigError("config must be an object");
  const o = raw as Record<string, unknown>;
  const known = new Set([
    "chainId",
    "hinkal",
    "token",
    "tokenDecimals",
    "auditEnvelopePath",
    "period",
    "rpcUrls",
    "limits",
    "armed",
    "depositAmount",
    "feeEstimate",
    "refundFeeReserve",
    "confirmations",
    "journalPath",
    "manifestPath",
    "startBlock",
    "spreadMinutes",
    "depositToFirstSpendMinutes",
    "privateRoutingDelaySeconds",
    "privateRoutingPollMs",
    "privateRoutingTimeoutMs",
  ]);
  for (const k of Object.keys(o)) if (!known.has(k)) throw new ConfigError(`unknown setting "${k}"`);
  const lim = o.limits as Record<string, unknown> | undefined;
  if (!lim || typeof lim !== "object") throw new ConfigError("limits is required (perLineMax and totalMax)");
  const fe = o.feeEstimate as Record<string, unknown> | undefined;
  if (!fe || typeof fe !== "object") throw new ConfigError("feeEstimate is required");
  if (typeof o.armed !== "boolean") throw new ConfigError("armed must be true or false");
  if (!Array.isArray(o.rpcUrls) || o.rpcUrls.length < 2 || o.rpcUrls.some((u) => typeof u !== "string" || u.trim().length === 0)) {
    throw new ConfigError("rpcUrls must list at least two non-empty RPC URLs for dual-RPC verification");
  }
  const uniqueRpcs = new Set((o.rpcUrls as string[]).map((u) => u.trim()));
  if (uniqueRpcs.size < 2) throw new ConfigError("rpcUrls must contain at least two distinct RPC URLs");
  const tokenDecimals = o.tokenDecimals !== undefined ? int(o.tokenDecimals, "tokenDecimals", 0) : 18;
  if (tokenDecimals > 36) throw new ConfigError("tokenDecimals must be <= 36");
  const cfg: RunnerConfig = {
    chainId: int(o.chainId, "chainId", 1),
    hinkal: addr(o.hinkal, "hinkal"),
    token: addr(o.token, "token"),
    tokenDecimals,
    ...(o.auditEnvelopePath !== undefined ? { auditEnvelopePath: str(o.auditEnvelopePath, "auditEnvelopePath") } : {}),
    period: str(o.period, "period"),
    rpcUrls: (o.rpcUrls as string[]).map((u) => u.trim()),
    limits: { perLineMax: big(lim.perLineMax, "limits.perLineMax"), totalMax: big(lim.totalMax, "limits.totalMax") },
    armed: o.armed,
    depositAmount: big(o.depositAmount, "depositAmount", true),
    feeEstimate: { flat: big(fe.flat, "feeEstimate.flat", true), bps: int(fe.bps, "feeEstimate.bps") },
    refundFeeReserve: big(o.refundFeeReserve, "refundFeeReserve", true),
    confirmations: int(o.confirmations, "confirmations", 1),
    journalPath: str(o.journalPath, "journalPath"),
    manifestPath: str(o.manifestPath, "manifestPath"),
    startBlock: int(o.startBlock, "startBlock", 0),
    ...(o.spreadMinutes !== undefined ? { spreadMinutes: int(o.spreadMinutes, "spreadMinutes", 0) } : {}),
    ...(o.depositToFirstSpendMinutes !== undefined
      ? { depositToFirstSpendMinutes: int(o.depositToFirstSpendMinutes, "depositToFirstSpendMinutes", 0) }
      : {}),
    ...(o.privateRoutingDelaySeconds !== undefined
      ? { privateRoutingDelaySeconds: int(o.privateRoutingDelaySeconds, "privateRoutingDelaySeconds", 0) }
      : {}),
    ...(o.privateRoutingPollMs !== undefined
      ? { privateRoutingPollMs: int(o.privateRoutingPollMs, "privateRoutingPollMs", 1) }
      : {}),
    ...(o.privateRoutingTimeoutMs !== undefined
      ? { privateRoutingTimeoutMs: int(o.privateRoutingTimeoutMs, "privateRoutingTimeoutMs", 1) }
      : {}),
  };
  if (cfg.privateRoutingDelaySeconds !== undefined && cfg.privateRoutingDelaySeconds > 86400) {
    throw new ConfigError("privateRoutingDelaySeconds must be <= 86400");
  }
  if (cfg.spreadMinutes !== undefined && cfg.spreadMinutes > 1440) {
    throw new ConfigError("spreadMinutes must be <= 1440");
  }
  if (cfg.depositToFirstSpendMinutes !== undefined && cfg.depositToFirstSpendMinutes > 10080) {
    throw new ConfigError("depositToFirstSpendMinutes must be <= 10080");
  }
  if (cfg.limits.perLineMax > cfg.limits.totalMax) throw new ConfigError("limits.perLineMax must be <= limits.totalMax");
  if (cfg.depositAmount > cfg.limits.totalMax) throw new ConfigError("depositAmount exceeds limits.totalMax");
  return cfg;
}

export function loadConfig(path: string): RunnerConfig {
  return parseConfig(JSON.parse(readFileSync(path, "utf8")));
}
