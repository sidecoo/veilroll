import {
  closeSync,
  constants,
  existsSync,
  fsyncSync,
  lstatSync,
  openSync,
  readFileSync,
  truncateSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import type { JournalRecord, StepId } from "./types.js";

export class JournalCorruptError extends Error {}
export class LockError extends Error {}

function assertNotSymlink(filePath: string): void {
  if (existsSync(filePath) && lstatSync(filePath).isSymbolicLink()) {
    throw new JournalCorruptError(`journal path ${filePath} must not be a symbolic link`);
  }
}

function isStepId(v: unknown): v is StepId {
  if (!v || typeof v !== "object") return false;
  const s = v as Record<string, unknown>;
  return (s.kind === "deposit" || s.kind === "line" || s.kind === "refund") && typeof s.id === "string" && s.id.length > 0;
}

/** Strict runtime schema validator for JSONL journal records (VR-09). */
export function validateJournalRecord(raw: unknown): JournalRecord {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new JournalCorruptError("journal record must be an object");
  }
  const r = raw as Record<string, unknown>;
  if (typeof r.ts !== "string" || r.ts.length === 0) throw new JournalCorruptError("journal record missing ts");
  if (r.t === "meta") {
    if (typeof r.manifestRoot !== "string" || typeof r.period !== "string") {
      throw new JournalCorruptError("meta record missing manifestRoot or period");
    }
    return raw as JournalRecord;
  }
  if (!isStepId(r.step)) throw new JournalCorruptError("journal record has invalid step");
  if (r.t === "intent") {
    if (r.method !== "deposit" && r.method !== "private" && r.method !== "public" && r.method !== "private_routing") {
      throw new JournalCorruptError("intent record has invalid method");
    }
    if (
      typeof r.to !== "string" ||
      typeof r.amount !== "string" ||
      !/^\d+$/.test(r.amount) ||
      typeof r.token !== "string" ||
      typeof r.balanceBefore !== "string" ||
      !/^\d+$/.test(r.balanceBefore) ||
      typeof r.attempt !== "number" ||
      !Number.isInteger(r.attempt) ||
      r.attempt < 1 ||
      !Array.isArray(r.inputs)
    ) {
      throw new JournalCorruptError("intent record has invalid fields");
    }
    for (const inp of r.inputs) {
      if (
        !inp ||
        typeof inp !== "object" ||
        typeof (inp as Record<string, unknown>).commitment !== "string" ||
        typeof (inp as Record<string, unknown>).nullifier !== "string" ||
        typeof (inp as Record<string, unknown>).amount !== "string"
      ) {
        throw new JournalCorruptError("intent record has invalid input note");
      }
    }
    return raw as JournalRecord;
  }
  if (r.t === "scheduled") {
    if (
      typeof r.attempt !== "number" ||
      !Number.isInteger(r.attempt) ||
      r.attempt < 1 ||
      typeof r.depositTxHash !== "string" ||
      r.depositTxHash.length === 0 ||
      typeof r.scheduleId !== "string" ||
      r.scheduleId.length === 0
    ) {
      throw new JournalCorruptError("scheduled record has invalid fields");
    }
    return raw as JournalRecord;
  }
  if (r.t === "result") {
    if (
      typeof r.attempt !== "number" ||
      !Number.isInteger(r.attempt) ||
      r.attempt < 1 ||
      typeof r.txHash !== "string" ||
      typeof r.block !== "number" ||
      typeof r.success !== "boolean"
    ) {
      throw new JournalCorruptError("result record has invalid fields");
    }
    return raw as JournalRecord;
  }
  if (r.t === "human") {
    if ((r.decision !== "resend" && r.decision !== "paid" && r.decision !== "unpaid") || typeof r.note !== "string") {
      throw new JournalCorruptError("human record has invalid fields");
    }
    if (r.txHash !== undefined && typeof r.txHash !== "string") {
      throw new JournalCorruptError("human record has invalid txHash");
    }
    return raw as JournalRecord;
  }
  throw new JournalCorruptError(`unknown journal record type ${String(r.t)}`);
}

function writeAllFsync(fd: number, data: Buffer): void {
  let offset = 0;
  while (offset < data.length) {
    const written = writeSync(fd, data, offset, data.length - offset);
    if (written <= 0) throw new JournalCorruptError("short write to journal");
    offset += written;
  }
  fsyncSync(fd);
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    return code === "EPERM";
  }
}

/** Append-only JSONL write-ahead journal with exclusive lockfile and fsync durability. */
export class FileJournal {
  constructor(readonly path: string) {}

  get lockPath(): string {
    return `${this.path}.lock`;
  }

  /**
   * Acquires an exclusive atomic lockfile (`O_CREAT | O_EXCL`) to prevent concurrent runner processes (VR-04).
   * Recovers a stale lock only if the recorded PID is proven dead; never silently bypasses an active lock.
   */
  acquireLock(): () => void {
    const lp = this.lockPath;
    assertNotSymlink(lp);
    const tryCreate = (): void => {
      const fd = openSync(lp, constants.O_CREAT | constants.O_EXCL | constants.O_RDWR, 0o600);
      try {
        const payload = Buffer.from(JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }) + "\n", "utf8");
        writeAllFsync(fd, payload);
      } finally {
        closeSync(fd);
      }
    };
    try {
      tryCreate();
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      let stale = false;
      let holder = "unknown";
      try {
        const raw = JSON.parse(readFileSync(lp, "utf8")) as { pid?: number; startedAt?: string };
        holder = `pid=${raw.pid ?? "?"} startedAt=${raw.startedAt ?? "?"}`;
        if (typeof raw.pid === "number" && raw.pid !== process.pid && !isPidAlive(raw.pid)) {
          stale = true;
        }
      } catch {
        // Unreadable or in-flight lockfile: treat as active, never blindly steal.
        stale = false;
      }
      if (!stale) {
        throw new LockError(`journal lock ${lp} is already held (${holder}); refusing concurrent run`);
      }
      try {
        unlinkSync(lp);
      } catch {
        /* another process may have just cleaned it */
      }
      try {
        tryCreate();
      } catch (e2) {
        if ((e2 as NodeJS.ErrnoException).code === "EEXIST") {
          throw new LockError(`journal lock ${lp} was acquired concurrently; refusing concurrent run`);
        }
        throw e2;
      }
    }
    let released = false;
    return () => {
      if (released) return;
      released = true;
      try {
        unlinkSync(lp);
      } catch {
        /* already removed */
      }
    };
  }

  append(rec: JournalRecord): void {
    validateJournalRecord(rec);
    assertNotSymlink(this.path);
    const buf = Buffer.from(JSON.stringify(rec) + "\n", "utf8");
    const fd = openSync(this.path, constants.O_CREAT | constants.O_APPEND | constants.O_WRONLY, 0o600);
    try {
      writeAllFsync(fd, buf);
    } finally {
      closeSync(fd);
    }
  }

  /**
   * Reads and schema-validates all records. A torn last line (incomplete JSON without trailing LF) is dropped
   * and reported. Any corrupt line in the middle or schema violation throws JournalCorruptError.
   */
  read(): { records: JournalRecord[]; tornTail: boolean } {
    assertNotSymlink(this.path);
    if (!existsSync(this.path)) return { records: [], tornTail: false };
    const text = readFileSync(this.path, "utf8");
    const lines = text.split("\n");
    const endsClean = text.length === 0 || text.endsWith("\n");
    const records: JournalRecord[] = [];
    let torn = false;
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i]!;
      if (l === "") continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(l);
      } catch {
        if (i === lines.length - 1 && !endsClean) {
          torn = true;
          continue;
        }
        throw new JournalCorruptError(`journal line ${i + 1} is not valid JSON`);
      }
      try {
        records.push(validateJournalRecord(parsed));
      } catch (e) {
        throw new JournalCorruptError(`journal line ${i + 1}: ${(e as Error).message}`);
      }
    }
    return { records, tornTail: torn };
  }

  /**
   * Repairs a file lacking a trailing LF:
   * - If the final line is a complete valid JournalRecord, appends `\n` + fsync (never deletes valid records!).
   * - Otherwise truncates the torn tail and fsyncs the file.
   */
  repairTail(): boolean {
    assertNotSymlink(this.path);
    if (!existsSync(this.path)) return false;
    const text = readFileSync(this.path, "utf8");
    if (text.length === 0 || text.endsWith("\n")) return false;
    const cut = text.lastIndexOf("\n") + 1;
    const tail = text.slice(cut);
    let validTail = false;
    try {
      validateJournalRecord(JSON.parse(tail));
      validTail = true;
    } catch {
      validTail = false;
    }
    if (validTail) {
      const fd = openSync(this.path, constants.O_APPEND | constants.O_WRONLY, 0o600);
      try {
        writeAllFsync(fd, Buffer.from("\n", "utf8"));
      } finally {
        closeSync(fd);
      }
      return true;
    }
    truncateSync(this.path, Buffer.byteLength(text.slice(0, cut), "utf8"));
    const fd = openSync(this.path, constants.O_RDWR, 0o600);
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    return true;
  }
}

/** Minimal surface the runner needs; tests inject a journal that fails at chosen points. */
export interface JournalLike {
  append(rec: JournalRecord): void;
  read(): { records: JournalRecord[]; tornTail: boolean };
  repairTail(): boolean;
  acquireLock?(): () => void;
}
