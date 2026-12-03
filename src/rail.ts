// SPDX-License-Identifier: Apache-2.0
// Settlement-rail interface and in-process MemoryRail reference implementation.

import type { ContractState } from "./machine.js";
import type { LockKind } from "./frames.js";
import { canonicalJson } from "./frames.js";
import { verifySecret } from "./locks.js";
import type { CanonicalRailId } from "./rails.js";

export interface LockTerms {
  contract: string; lock: LockKind; statement: string; amount: string; asset: string;
  payer: string; payee: string; claimByMs: number; refundAfterMs: number;
}

export function lockTerms(state: ContractState): LockTerms {
  if (!state.contract || !state.statement || !state.payerDid || !state.payeeDid) {
    throw new Error(`tclk: contract is not accepted yet (status ${state.status})`);
  }
  return {
    contract: state.contract, lock: state.offer.lock, statement: state.statement,
    amount: state.offer.amount, asset: state.offer.asset, payer: state.payerDid,
    payee: state.payeeDid, claimByMs: state.offer.claimByMs, refundAfterMs: state.offer.refundAfterMs,
  };
}

export interface SettlementRail {
  readonly id: CanonicalRailId;
  lock(terms: LockTerms): Promise<string>;
  verifyLock(terms: LockTerms, ref: string): Promise<boolean>;
  claim(ref: string, secret: string): Promise<void>;
  refund(ref: string): Promise<void>;
}

type MemoryLockStatus = "locked" | "claimed" | "refunded";
interface MemoryLock { terms: LockTerms; status: MemoryLockStatus; secret?: string; }

export class MemoryRail implements SettlementRail {
  private readonly locks = new Map<string, MemoryLock>();
  constructor(readonly id: CanonicalRailId = "memory", private readonly clock: () => number = Date.now) {}

  async lock(terms: LockTerms): Promise<string> {
    if (this.locks.has(terms.contract)) throw new Error(`tclk: rail already holds a lock for ${terms.contract}`);
    if (this.clock() >= terms.refundAfterMs) throw new Error("tclk: refusing to lock into an already-open refund window");
    this.locks.set(terms.contract, { terms, status: "locked" });
    return terms.contract;
  }

  async verifyLock(terms: LockTerms, ref: string): Promise<boolean> {
    const held = this.locks.get(ref);
    return held !== undefined && held.status === "locked" && canonicalJson(held.terms) === canonicalJson(terms);
  }

  async claim(ref: string, secret: string): Promise<void> {
    const held = this.requireLocked(ref, "claim");
    if (this.clock() >= held.terms.refundAfterMs) throw new Error("tclk: claim after refundAfterMs");
    if (!verifySecret(held.terms.lock, held.terms.statement, secret)) throw new Error("tclk: secret does not open the statement");
    this.locks.set(ref, { ...held, status: "claimed", secret });
  }

  async refund(ref: string): Promise<void> {
    const held = this.requireLocked(ref, "refund");
    if (this.clock() < held.terms.refundAfterMs) throw new Error("tclk: refund before refundAfterMs");
    this.locks.set(ref, { ...held, status: "refunded" });
  }

  status(ref: string): MemoryLockStatus | undefined { return this.locks.get(ref)?.status; }

  private requireLocked(ref: string, op: string): MemoryLock {
    const held = this.locks.get(ref);
    if (!held) throw new Error(`tclk: ${op} on an unknown lock ${ref}`);
    if (held.status !== "locked") throw new Error(`tclk: ${op} on a ${held.status} lock`);
    return held;
  }
}
