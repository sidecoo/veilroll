import { mkdtempSync, readFileSync, rmSync, writeFileSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { FileJournal, JournalCorruptError } from "../src/journal.js";
import type { JournalRecord } from "../src/types.js";

let dir: string;
let file: string;
beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), "veilroll-journal-test-"));
  file = path.join(dir, "j.jsonl");
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));
const rec = (id: string): JournalRecord => ({ t: "human", step: { kind: "line", id }, decision: "paid", note: "n", ts: "2026-12-18T00:00:00Z" });

describe("FileJournal", () => {
  it("appends one JSON line per record and reads them back in order", () => {
    const j = new FileJournal(file);
    j.append(rec("a"));
    j.append(rec("b"));
    expect(readFileSync(file, "utf8").split("\n").filter(Boolean)).toHaveLength(2);
    expect(j.read().records.map((r) => (r as { step: { id: string } }).step.id)).toEqual(["a", "b"]);
  });
  it("a missing file is an empty journal", () => {
    expect(new FileJournal(file).read()).toEqual({ records: [], tornTail: false });
  });
  it("a torn last line is dropped, reported, and cut off by repairTail", () => {
    const j = new FileJournal(file);
    j.append(rec("a"));
    appendFileSync(file, '{"t":"intent","step":{"kind":"li');
    const r = j.read();
    expect(r.tornTail).toBe(true);
    expect(r.records).toHaveLength(1);
    expect(j.repairTail()).toBe(true);
    j.append(rec("b"));
    expect(j.read().tornTail).toBe(false);
    expect(j.read().records).toHaveLength(2);
    expect(j.repairTail()).toBe(false);
  });
  it("garbage in the middle is not tolerated", () => {
    writeFileSync(file, JSON.stringify(rec("a")) + "\nnot json\n" + JSON.stringify(rec("b")) + "\n");
    expect(() => new FileJournal(file).read()).toThrow(JournalCorruptError);
  });
});
