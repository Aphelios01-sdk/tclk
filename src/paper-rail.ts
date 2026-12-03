// SPDX-License-Identifier: Apache-2.0
// Non-value rehearsal settlement rail backed by CAS-updated technocore notes.

import { isValidStatement, type LockKind } from "./frames.js";
import { verifySecret } from "./locks.js";
import type { LockTerms, SettlementRail } from "./rail.js";

export const PAPER_RECORD_PREFIX = "tclkpaper1" as const;

export interface NoteStore {
  get(ns: string, key: string): Promise<string | null>;
  set(ns: string, key: string, value: string, condition?: { ifAbsent: true } | { if: string }): Promise<boolean>;
}

export type PaperStatus = "locked" | "claimed" | "refunded";
export interface PaperRecord {
  status: PaperStatus; lock: LockKind; statement: string; refundAfterMs: number; secret?: string;
}

const CONTRACT_ID = /^0x[0-9a-f]{64}$/;

export function encodePaperRecord(r: PaperRecord): string {
  const head = `${PAPER_RECORD_PREFIX} ${r.status} ${r.lock} ${r.statement} ${r.refundAfterMs}`;
  return r.secret === undefined ? head : `${head} ${r.secret}`;
}

export function decodePaperRecord(value: string): PaperRecord | null {
  const parts = value.split(" ");
  if (parts.length < 5 || parts.length > 6) return null;
  const [prefix, status, lock, statement, refundAfter, secret] = parts;
  if (prefix !== PAPER_RECORD_PREFIX) return null;
  if (status !== "locked" && status !== "claimed" && status !== "refunded") return null;
  if (lock !== "hash" && lock !== "point") return null;
  if (!isValidStatement(lock, statement)) return null;
  const refundAfterMs = Number(refundAfter);
  if (!Number.isSafeInteger(refundAfterMs) || refundAfterMs <= 0) return null;
  if (secret !== undefined && !/^0x[0-9a-f]{64}$/.test(secret)) return null;
  if ((status === "claimed") !== (secret !== undefined)) return null;
  return { status, lock, statement, refundAfterMs, ...(secret === undefined ? {} : { secret }) };
}

export function paperNote(contract: string): { ns: string; key: string } {
  if (!CONTRACT_ID.test(contract)) throw new Error(`tclk: malformed contract id: ${contract}`);
  return { ns: `tclk-paper-${contract.slice(2, 4)}`, key: contract.slice(4, 18) };
}

export class PaperRail implements SettlementRail {
  readonly id = "paper";
  constructor(private readonly notes: NoteStore, private readonly clock: () => number = Date.now) {}

  async lock(terms: LockTerms): Promise<string> {
    if (this.clock() >= terms.refundAfterMs) throw new Error("tclk: refusing to lock into an already-open refund window");
    const { ns, key } = paperNote(terms.contract);
    const record: PaperRecord = { status: "locked", lock: terms.lock, statement: terms.statement, refundAfterMs: terms.refundAfterMs };
    if (!(await this.notes.set(ns, key, encodePaperRecord(record), { ifAbsent: true }))) {
      throw new Error(`tclk: paper rail already has a record for ${terms.contract}`);
    }
    return terms.contract;
  }

  async verifyLock(terms: LockTerms, ref: string): Promise<boolean> {
    if (ref !== terms.contract) return false;
    const record = await this.read(ref);
    return (
      record !== null &&
      record.status === "locked" &&
      record.lock === terms.lock &&
      record.statement === terms.statement &&
      record.refundAfterMs === terms.refundAfterMs
    );
  }

  async claim(ref: string, secret: string): Promise<void> {
    const { current, record } = await this.requireLocked(ref, "claim");
    if (this.clock() >= record.refundAfterMs) throw new Error("tclk: claim after refundAfterMs");
    if (!verifySecret(record.lock, record.statement, secret)) throw new Error("tclk: secret does not open the statement");
    await this.advance(ref, current, { ...record, status: "claimed", secret });
  }

  async refund(ref: string): Promise<void> {
    const { current, record } = await this.requireLocked(ref, "refund");
    if (this.clock() < record.refundAfterMs) throw new Error("tclk: refund before refundAfterMs");
    await this.advance(ref, current, { ...record, status: "refunded" });
  }

  async read(ref: string): Promise<PaperRecord | null> {
    const { ns, key } = paperNote(ref);
    const value = await this.notes.get(ns, key);
    return value === null ? null : decodePaperRecord(value);
  }

  private async requireLocked(ref: string, op: string): Promise<{ current: string; record: PaperRecord }> {
    const { ns, key } = paperNote(ref);
    const current = await this.notes.get(ns, key);
    if (current === null) throw new Error(`tclk: ${op} on an unknown paper record ${ref}`);
    const record = decodePaperRecord(current);
    if (record === null) throw new Error(`tclk: ${op} on an unreadable paper record ${ref}`);
    if (record.status !== "locked") throw new Error(`tclk: ${op} on a ${record.status} record`);
    return { current, record };
  }

  private async advance(ref: string, expected: string, next: PaperRecord): Promise<void> {
    const { ns, key } = paperNote(ref);
    if (!(await this.notes.set(ns, key, encodePaperRecord(next), { if: expected }))) {
      throw new Error(`tclk: paper record for ${ref} changed under us`);
    }
  }
}

export class MemoryNoteStore implements NoteStore {
  private readonly values = new Map<string, string>();
  async get(ns: string, key: string): Promise<string | null> { return this.values.get(`${ns}/${key}`) ?? null; }

  async set(ns: string, key: string, value: string, condition?: { ifAbsent: true } | { if: string }): Promise<boolean> {
    const path = `${ns}/${key}`;
    const current = this.values.get(path);
    if (condition !== undefined) {
      if ("ifAbsent" in condition && current !== undefined) return false;
      if ("if" in condition && current !== condition.if) return false;
    }
    this.values.set(path, value);
    return true;
  }

  raw(ns: string, key: string): string | undefined { return this.values.get(`${ns}/${key}`); }
}
