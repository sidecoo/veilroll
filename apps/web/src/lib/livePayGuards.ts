/**
 * Lightweight, zero-SDK pre-flight guards and localStorage persistence for /pay.
 * Kept separate from `hinkalBrowserClient.ts` so the live SDK wrapper stays 100% dynamically imported.
 */
import { isAddress } from "ethers";
import type { ManifestLine } from "@veilroll/core/src/index.js";

export const PENDING_PR_STORAGE_KEY = "veilroll:v6:pending-pr-schedule";

/** Placeholder addresses used in the /pay sample preset; blocked from live execution so funds are never misrouted. */
export const DEMO_PLACEHOLDER_RECIPIENTS = new Set([
  "0x000000000000000000000000000000000000dea1",
  "0x000000000000000000000000000000000000dea2",
  "0x000000000000000000000000000000000000dea3",
  "0x000000000000000000000000000000000000dea4",
  "0x000000000000000000000000000000000000dea5",
]);

export interface SavedPendingSchedule {
  scheduleId: string;
  depositTxHash: string;
  payerAddress: string;
  delaySeconds: number;
  submittedAtUtc: string;
  recipients: { lineId: string; address: string; amountWei: string }[];
  completed?: boolean;
}

export interface ModeCompatibilityCheck {
  ok: boolean;
  skippedLineIds: string[];
  placeholderLineIds: string[];
  error?: string;
}

export function loadSavedPendingSchedule(): SavedPendingSchedule | null {
  try {
    if (typeof window === "undefined" || !window.localStorage) return null;
    const raw = window.localStorage.getItem(PENDING_PR_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<SavedPendingSchedule>;
    if (!parsed?.scheduleId || !parsed?.depositTxHash || !Array.isArray(parsed.recipients)) return null;
    return parsed as SavedPendingSchedule;
  } catch {
    return null;
  }
}

export function savePendingSchedule(rec: SavedPendingSchedule): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    window.localStorage.setItem(PENDING_PR_STORAGE_KEY, JSON.stringify(rec));
  } catch {
    /* ignore storage quota / private mode restrictions */
  }
}

export function clearSavedPendingSchedule(): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    window.localStorage.removeItem(PENDING_PR_STORAGE_KEY);
  } catch {
    /* ignore */
  }
}

/**
 * Prevents silent line skipping on /pay:
 * - In `private_routing`, rejects any manifest containing `private` (shielded) lines instead of silently dropping them,
 *   and rejects placeholder demo addresses (`0x...dea1..dea5`) before broadcasting real funds.
 * - In `transfer`, requires at least one `private` line and rejects manifests mixing `public` / `private_routing` lines.
 */
export function validateLiveLinesForMode(
  mode: "private_routing" | "deposit" | "transfer",
  lines: ManifestLine[],
): ModeCompatibilityCheck {
  if (mode === "deposit") {
    return { ok: true, skippedLineIds: [], placeholderLineIds: [] };
  }

  if (mode === "private_routing") {
    const skipped = lines.filter((l) => l.method === "private").map((l) => l.lineId);
    if (skipped.length > 0) {
      return {
        ok: false,
        skippedLineIds: skipped,
        placeholderLineIds: [],
        error: `Cannot run Private Routing on a mixed manifest: shielded line(s) ${skipped.join(", ")} are not supported by depositAndWithdraw and would be skipped. Load a Private Routing manifest or remove shielded lines before executing.`,
      };
    }
    const prLines = lines.filter((l) => l.method === "private_routing" || l.method === "public");
    if (prLines.length === 0) {
      return {
        ok: false,
        skippedLineIds: [],
        placeholderLineIds: [],
        error: "Add at least one EVM recipient line (method: private_routing or public) for Private Routing.",
      };
    }
    const placeholders = prLines
      .filter((l) => DEMO_PLACEHOLDER_RECIPIENTS.has(l.address.toLowerCase()))
      .map((l) => l.lineId);
    if (placeholders.length > 0) {
      return {
        ok: false,
        skippedLineIds: [],
        placeholderLineIds: placeholders,
        error: `Replace demo placeholder recipient address(es) on line(s) ${placeholders.join(", ")} with real contractor EVM addresses before executing with live funds.`,
      };
    }
    for (const l of prLines) {
      if (!isAddress(l.address) || l.address.toLowerCase() === "0x0000000000000000000000000000000000000000") {
        return {
          ok: false,
          skippedLineIds: [],
          placeholderLineIds: [],
          error: `Invalid EVM recipient address on line ${l.lineId}`,
        };
      }
    }
    return { ok: true, skippedLineIds: [], placeholderLineIds: [] };
  }

  // mode === "transfer" (Shielded -> Shielded)
  const nonPrivate = lines.filter((l) => l.method !== "private").map((l) => l.lineId);
  const privLines = lines.filter((l) => l.method === "private");
  if (privLines.length === 0) {
    return {
      ok: false,
      skippedLineIds: nonPrivate,
      placeholderLineIds: [],
      error: "Add at least one 'private' contractor line with a Hinkal stealth address for Shielded→Shielded transfer.",
    };
  }
  if (nonPrivate.length > 0) {
    return {
      ok: false,
      skippedLineIds: nonPrivate,
      placeholderLineIds: [],
      error: `Cannot run Shielded→Shielded transfer on a mixed manifest: public/routing line(s) ${nonPrivate.join(", ")} would be skipped. Remove non-private lines or execute each rail separately.`,
    };
  }
  return { ok: true, skippedLineIds: [], placeholderLineIds: [] };
}
