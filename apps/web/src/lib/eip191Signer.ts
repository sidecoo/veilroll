import { Wallet, getAddress, hexlify, toUtf8Bytes } from "ethers";
import {
  CORPORATE_DELEGATION_SCHEMA,
  HINKAL_BSC,
  USDT_BSC,
  buildAuditMessage,
  buildCorporateDelegationMessage,
  buildTree,
  totalsByToken,
  verifyAuditEnvelope,
  verifyCorporateDelegation,
  type AuditFields,
  type AuditVerification,
  type CorporateDelegationCert,
  type CorporateDelegationFields,
  type CorporateDelegationVerification,
  type ManifestLine,
  type SerializedAuditEnvelope,
} from "@veilroll/core/src/index.js";

export interface Eip1193Provider {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
}

declare global {
  interface Window {
    ethereum?: Eip1193Provider;
  }
}

export type SignerMode = "eip1193" | "ephemeral_demo";

export interface SignedManifestResult {
  mode: SignerMode;
  signerAddress: string;
  message: string;
  envelope: SerializedAuditEnvelope;
  verification: AuditVerification;
}

export interface SignedDelegationResult {
  mode: SignerMode;
  signerAddress: string;
  cert: CorporateDelegationCert;
  verification: CorporateDelegationVerification;
}

export function createEphemeralWallet(): Wallet {
  const bytes = new Uint8Array(32);
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 32; i++) bytes[i] = ((Date.now() + i * 37) & 0xff) || 1;
  }
  const hex = "0x" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return new Wallet(hex);
}

export function hasInjectedEthereum(): boolean {
  return typeof window !== "undefined" && typeof window.ethereum?.request === "function";
}

/**
 * Signs an EIP-191 UTF-8 message strictly via local EIP-1193 provider IPC (`personal_sign`)
 * or an in-memory ephemeral ethers Wallet — issuing ZERO fetch/XHR/WebSocket network calls
 * so strict CSP `connect-src 'none'` remains 100% intact.
 */
async function signEip191MessageZeroNetwork(
  message: string,
  mode: SignerMode,
  preferredAddress?: string,
): Promise<{ signerAddress: string; signature: string }> {
  if (mode === "eip1193") {
    if (!hasInjectedEthereum()) {
      throw new Error(
        "No EIP-1193 wallet (window.ethereum) detected in this browser. Install MetaMask or use the Ephemeral Demo Key button.",
      );
    }
    const provider = window.ethereum!;
    const accounts = (await provider.request({ method: "eth_requestAccounts" })) as string[];
    const acct = preferredAddress && accounts.some((a) => a.toLowerCase() === preferredAddress.toLowerCase())
      ? preferredAddress
      : accounts[0];
    if (!acct) throw new Error("Wallet returned no authorized accounts.");
    const checksummed = getAddress(acct.toLowerCase());
    const hexMsg = hexlify(toUtf8Bytes(message));
    const sig = (await provider.request({
      method: "personal_sign",
      params: [hexMsg, checksummed],
    })) as string;
    if (typeof sig !== "string" || !sig.startsWith("0x")) {
      throw new Error("Wallet personal_sign did not return a valid hex signature.");
    }
    return { signerAddress: checksummed, signature: sig };
  }

  const wallet = createEphemeralWallet();
  const signature = await wallet.signMessage(message);
  return { signerAddress: wallet.address, signature };
}

export async function signAuditManifestZeroNetwork(args: {
  lines: ManifestLine[];
  period: string;
  depositAmount: bigint;
  mode: SignerMode;
}): Promise<SignedManifestResult> {
  if (args.lines.length === 0) {
    throw new Error("Manifest has no valid payroll lines to sign.");
  }
  const tree = buildTree(args.lines);
  const total = totalsByToken(args.lines);
  const depositPlan: Record<string, bigint> = { [USDT_BSC.toLowerCase()]: args.depositAmount };

  // Resolve signer address first so `payerAddress` inside the signed AuditFields matches the signer!
  let signerAddress: string;
  let signature: string;
  let message: string;
  let fields: AuditFields;

  if (args.mode === "eip1193") {
    if (!hasInjectedEthereum()) {
      throw new Error(
        "No EIP-1193 wallet (window.ethereum) detected in this browser. Install MetaMask or use the Ephemeral Demo Key button.",
      );
    }
    const accounts = (await window.ethereum!.request({ method: "eth_requestAccounts" })) as string[];
    if (!accounts?.[0]) throw new Error("Wallet returned no authorized accounts.");
    const payer = getAddress(accounts[0].toLowerCase());
    fields = {
      chainId: 56,
      hinkalContract: HINKAL_BSC,
      period: args.period.trim() || "2026-12",
      payerAddress: payer,
      root: tree.root,
      total,
      lineCount: args.lines.length,
      depositPlan,
    };
    message = buildAuditMessage(fields);
    const signed = await signEip191MessageZeroNetwork(message, "eip1193", payer);
    signerAddress = signed.signerAddress;
    signature = signed.signature;
  } else {
    const wallet = createEphemeralWallet();
    fields = {
      chainId: 56,
      hinkalContract: HINKAL_BSC,
      period: args.period.trim() || "2026-12",
      payerAddress: wallet.address,
      root: tree.root,
      total,
      lineCount: args.lines.length,
      depositPlan,
    };
    message = buildAuditMessage(fields);
    signerAddress = wallet.address;
    signature = await wallet.signMessage(message);
  }

  const verification = verifyAuditEnvelope({
    lines: args.lines,
    fields,
    signature,
    expectedSigner: signerAddress,
  });

  const envelope: SerializedAuditEnvelope = {
    fields: {
      chainId: fields.chainId,
      hinkalContract: fields.hinkalContract,
      period: fields.period,
      payerAddress: fields.payerAddress,
      root: fields.root,
      total: Object.fromEntries(Object.entries(fields.total).map(([k, v]) => [k, v.toString()])),
      lineCount: fields.lineCount,
      depositPlan: Object.fromEntries(Object.entries(fields.depositPlan).map(([k, v]) => [k, v.toString()])),
    },
    signature,
  };

  return { mode: args.mode, signerAddress, message, envelope, verification };
}

export async function signCorporateDelegationZeroNetwork(args: {
  ephemeralPayerAddress: string;
  period: string;
  legalName: string;
  maxBudgetWei: bigint;
  mode: SignerMode;
}): Promise<SignedDelegationResult> {
  const nowSec = Math.floor(Date.now() / 1000);
  const nonceBytes = new Uint8Array(32);
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    globalThis.crypto.getRandomValues(nonceBytes);
  } else {
    nonceBytes.fill(0x42);
  }
  const nonce = "0x" + Array.from(nonceBytes, (b) => b.toString(16).padStart(2, "0")).join("");

  let treasuryAddress: string;
  let signature: string;
  let fields: CorporateDelegationFields;

  if (args.mode === "eip1193") {
    if (!hasInjectedEthereum()) {
      throw new Error(
        "No EIP-1193 wallet (window.ethereum) detected in this browser. Install MetaMask or use the Ephemeral Demo Key button.",
      );
    }
    const accounts = (await window.ethereum!.request({ method: "eth_requestAccounts" })) as string[];
    if (!accounts?.[0]) throw new Error("Wallet returned no authorized accounts.");
    treasuryAddress = getAddress(accounts[0].toLowerCase());
    fields = {
      chainId: 56,
      hinkalContract: HINKAL_BSC,
      entityId: "browser-eip191-treasury",
      legalName: args.legalName.trim() || "DAO Treasury (Browser EIP-191 Signed)",
      treasuryAddress,
      period: args.period,
      ephemeralPayerAddress: getAddress(args.ephemeralPayerAddress.toLowerCase()),
      token: USDT_BSC,
      maxBudgetWei: args.maxBudgetWei.toString(),
      issuedAt: nowSec - 60,
      expiresAt: nowSec + 7 * 86400,
      nonce,
    };
    const msg = buildCorporateDelegationMessage(fields);
    const signed = await signEip191MessageZeroNetwork(msg, "eip1193", treasuryAddress);
    signature = signed.signature;
  } else {
    const wallet = createEphemeralWallet();
    treasuryAddress = wallet.address;
    fields = {
      chainId: 56,
      hinkalContract: HINKAL_BSC,
      entityId: "ephemeral-demo-treasury",
      legalName: args.legalName.trim() || "Demo DAO Foundation (In-Memory Key)",
      treasuryAddress,
      period: args.period,
      ephemeralPayerAddress: getAddress(args.ephemeralPayerAddress.toLowerCase()),
      token: USDT_BSC,
      maxBudgetWei: args.maxBudgetWei.toString(),
      issuedAt: nowSec - 60,
      expiresAt: nowSec + 7 * 86400,
      nonce,
    };
    signature = await wallet.signMessage(buildCorporateDelegationMessage(fields));
  }

  const cert: CorporateDelegationCert = {
    schema: CORPORATE_DELEGATION_SCHEMA,
    fields,
    signature,
  };

  const verification = verifyCorporateDelegation({
    cert,
    expectedPayerAddress: fields.ephemeralPayerAddress,
    expectedTreasuryAddress: treasuryAddress,
    expectedPeriod: fields.period,
    expectedChainId: 56,
    expectedHinkalContract: HINKAL_BSC,
    expectedToken: USDT_BSC,
    requiredBudgetWei: 800_000_000_000_000_000n,
    atTimestampSec: nowSec,
  });

  return { mode: args.mode, signerAddress: treasuryAddress, cert, verification };
}
