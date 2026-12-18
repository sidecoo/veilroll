/** Replaces any occurrence of the given secrets (with or without a 0x prefix, case-insensitively) with [REDACTED]. */
export function redactSecrets(text: string, secrets: readonly (string | undefined)[] = []): string {
  let out = text;
  const needles = new Set<string>();
  for (const raw of secrets) {
    if (!raw) continue;
    const trimmed = raw.trim();
    if (trimmed.length < 8) continue;
    needles.add(trimmed);
    if (/^0x/i.test(trimmed)) needles.add(trimmed.slice(2));
  }
  // Replace longer needles first so `0x<hex>` is replaced as one unit rather than leaving `0x[REDACTED]`.
  const ordered = [...needles].sort((a, b) => b.length - a.length);
  for (const needle of ordered) {
    const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    out = out.replace(new RegExp(escaped, "gi"), "[REDACTED]");
  }
  return out;
}

/** Recursively redacts any string fields inside an error payload or object. */
export function redactValue(val: unknown, secrets: readonly (string | undefined)[] = [], seen = new WeakSet<object>()): unknown {
  if (typeof val === "string") return redactSecrets(val, secrets);
  if (!val || typeof val !== "object") return val;
  if (seen.has(val)) return "[Circular]";
  seen.add(val);
  if (Array.isArray(val)) return val.map((item) => redactValue(item, secrets, seen));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
    out[k] = redactValue(v, secrets, seen);
  }
  return out;
}

/** Returns a copy of `err` whose message, stack, cause, and enumerable fields have all given secrets removed. */
export function redactError(err: unknown, secrets: readonly (string | undefined)[] = []): Error {
  const src = err instanceof Error ? err : new Error(String(err));
  const out = new Error(redactSecrets(src.message, secrets));
  out.name = src.name;
  if (src.stack) out.stack = redactSecrets(src.stack, secrets);
  const cause = (src as { cause?: unknown }).cause;
  if (cause !== undefined) {
    (out as { cause?: unknown }).cause = cause instanceof Error ? redactError(cause, secrets) : redactValue(cause, secrets);
  }
  return out;
}
