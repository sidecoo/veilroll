import type { ManifestLine } from "@veilroll/audit/src/manifest.js";

/** Settings file (JSON). Amounts are decimal strings in the token's smallest unit. */
export interface RunnerConfig {
  chainId: number;
  hinkal: string;
  token: string;
  period: string;
  rpcUrls: string[];
  /** Hard caps, checked by the program before every send. */
  limits: { perLineMax: bigint; totalMax: bigint };
  /** ERC-20 token decimals (default 18; cross-checked on-chain in CLI). */
  tokenDecimals?: number;
  /** Optional path to the signed audit envelope JSON verified before sending. */
  auditEnvelopePath?: string;
  /** Must be `true` AND env VEILROLL_ARMED=1 for live mode. */
  armed: boolean;
  /** Amount shielded in the opening deposit. Must cover the lines plus fees and be <= limits.totalMax. */
  depositAmount: bigint;
  /** Per-operation relayer fee estimate (plan only): flat + bps of the amount. */
  feeEstimate: { flat: bigint; bps: number };
  /** Left in the account when sending the final refund so the relayer fee can be paid from it. */
  refundFeeReserve: bigint;
  /** Blocks to wait before a transaction counts as confirmed. */
  confirmations: number;
  journalPath: string;
  manifestPath: string;
  /** First block to scan for the account's notes (the payer wallet's creation block). */
  startBlock: number;
  /** Optional advisory delay (minutes, 0..1440) for spreading public withdrawals (planning & firewall only). */
  spreadMinutes?: number;
  /** Optional planned wait (minutes, 0..10080) between shielding deposit and first spend (planning & firewall only). */
  depositToFirstSpendMinutes?: number;
  /** Optional Private Routing (depositAndWithdraw) relayer completion delay in seconds (0..86400). */
  privateRoutingDelaySeconds?: number;
  /** Optional poll interval in ms while waiting for Private Routing scheduled withdrawal (default 4000). */
  privateRoutingPollMs?: number;
  /** Optional timeout in ms while waiting for Private Routing scheduled withdrawal (default max(180s, delay + 300s)). */
  privateRoutingTimeoutMs?: number;
}

export interface NoteRef {
  commitment: bigint;
  nullifier: bigint;
  amount: bigint;
}

/** Read-only view of the payer's shielded account on chain. */
export interface AccountView {
  unspentNotes(token: string): Promise<NoteRef[]>;
  /** The transaction that spent this nullifier, or null when it is still unspent. Throws if the chain cannot be read. */
  spentBy(nullifier: bigint): Promise<{ txHash: string; block: number } | null>;
  /**
   * Verifies that `txHash` actually paid `intent` (public ERC-20 transfer to `to` for `amount`,
   * or private commitment recomputation match). Required before recovering an intent as "paid".
   */
  verifySpendTx?(
    txHash: string,
    intent: { method: "private" | "public" | "private_routing"; to: string; token: string; amount: bigint },
  ): Promise<"matched" | "unmatched" | "unknown">;
}

export interface ConfirmResult {
  block: number;
  success: boolean;
}
export interface ChainReader {
  /** Resolves when `txHash` has `confirmations` blocks on top, null if it never appears. */
  waitConfirmed(txHash: string, confirmations: number): Promise<ConfirmResult | null>;
}

export interface UnsignedTx {
  to: string;
  data: string;
  value?: string;
}

/** What dry-run may touch: it can build an unsigned deposit and nothing else. */
export interface DryRunAdapter {
  payerAddress(): Promise<string>;
  /** SDK `deposit(..., returnTxData: true)`: unsigned transaction data, nothing signed or sent. */
  buildDepositTx(amount: bigint): Promise<UnsignedTx>;
}

export interface PrivateRoutingResult {
  depositTxHash: string;
  scheduleId: string;
  withdrawTxHash?: string;
}

/** What live mode may touch. Only ever constructed after the ARMED gate. Each call returns the tx hash. */
export interface LiveAdapter extends DryRunAdapter {
  deposit(amount: bigint): Promise<string>;
  transfer(amount: bigint, privateAddress: string): Promise<string>;
  withdraw(amount: bigint, to: string): Promise<string>;
  /** Hinkal Private Routing (public-to-public via depositAndWithdraw). */
  depositAndWithdraw?(
    recipientAmounts: bigint[],
    recipientAddresses: string[],
    txCompletionTime?: number,
  ): Promise<PrivateRoutingResult>;
  /** Polls Hinkal's scheduled withdrawal status for a depositAndWithdraw scheduleId. */
  checkScheduledStatus?(scheduleId: string): Promise<{ status: string; txHashes: string[] }>;
}

export type StepKind = "deposit" | "line" | "refund";
export interface StepId {
  kind: StepKind;
  /** lineId for lines, "deposit" / "refund" otherwise. */
  id: string;
}

export type Journal = JournalRecord[];
export type JournalRecord =
  | {
      t: "meta";
      manifestRoot: string;
      period: string;
      ts: string;
    }
    | {
      t: "intent";
      step: StepId;
      method: "deposit" | "private" | "public" | "private_routing";
      to: string;
      amount: string;
      token: string;
      /** Unspent notes of the account at the moment of the intent (a superset of what the SDK will spend). */
      inputs: { commitment: string; nullifier: string; amount: string }[];
      /** Sum of the unspent notes at intent time (used to recognise a deposit that landed). */
      balanceBefore: string;
      attempt: number;
      ts: string;
    }
  | {
      t: "scheduled";
      step: StepId;
      attempt: number;
      depositTxHash: string;
      scheduleId: string;
      ts: string;
    }
  | {
      t: "result";
      step: StepId;
      attempt: number;
      txHash: string;
      block: number;
      success: boolean;
      recovered?: boolean;
      /** For private_routing steps, records the opening DepositOnChainUtxos tx hash alongside the verified withdrawal txHash. */
      depositTxHash?: string;
      /** For private_routing steps, records Hinkal's relayer scheduleId. */
      scheduleId?: string;
      ts: string;
    }
  | { t: "human"; step: StepId; decision: "resend" | "paid" | "unpaid"; note: string; txHash?: string; ts: string };

export type StepState =
  | { state: "unpaid" }
  | { state: "paid"; txHash: string; recovered: boolean }
  | { state: "unknown"; reason: string }
  | { state: "resend_approved" };

export type { ManifestLine };
