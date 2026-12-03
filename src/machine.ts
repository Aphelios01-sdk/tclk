// SPDX-License-Identifier: Apache-2.0
// Pure, fail-closed tclk/1 contract state machine.

import {
  type AcceptFrame, type OfferFrame, type PresigRef, type TclkFrame,
  contractId, isValidStatement, validateFrame,
} from "./frames.js";
import { verifySecret } from "./locks.js";
import { normalizeRailId } from "./rails.js";

export type TclkStatus = "proposed" | "accepted" | "locked" | "claimed" | "refunded" | "cancelled";
export const TCLK_TERMINAL_STATUSES: ReadonlySet<TclkStatus> = new Set(["claimed", "refunded", "cancelled"]);

export interface ContractState {
  status: TclkStatus;
  offer: OfferFrame;
  payerDid?: string;
  payeeDid?: string;
  payerKey?: string;
  payeeKey?: string;
  contract?: string;
  statement?: string;
  rail?: string;
  railRef?: string;
  presig?: PresigRef;
  secret?: string;
}

export interface StepResult { state: ContractState; ok: boolean; reason?: string; }

export function openContract(offer: OfferFrame): ContractState {
  validateFrame(offer);
  const isPayer = offer.role === "payer";
  return {
    status: "proposed",
    offer,
    payerDid: isPayer ? offer.from : undefined,
    payeeDid: isPayer ? undefined : offer.from,
    payerKey: isPayer ? offer.paymentKey : undefined,
    payeeKey: isPayer ? undefined : offer.paymentKey,
  };
}

const reject = (state: ContractState, reason: string): StepResult => ({ state, ok: false, reason });
const isParty = (state: ContractState, did: string): boolean =>
  did === state.offer.from || did === state.payerDid || did === state.payeeDid;

function tclk1OfferIncludesRail(offered: readonly string[], selected: string): boolean {
  if (offered.includes(selected)) return true;
  let target: string;
  try { target = normalizeRailId(selected); } catch { return false; }
  return offered.some((rail) => { try { return normalizeRailId(rail) === target; } catch { return false; } });
}

export function applyFrame(state: ContractState, frame: TclkFrame, nowMs: number): StepResult {
  if (!Number.isFinite(nowMs) || nowMs < 0) return reject(state, "tclk: nowMs must be a finite non-negative number");
  try { validateFrame(frame); } catch (error) {
    return reject(state, error instanceof Error ? error.message : "invalid frame");
  }

  switch (frame.type) {
    case "offer":
      return reject(state, "contract is already open");

    case "accept": {
      const accept = frame as AcceptFrame;
      if (state.status !== "proposed") return reject(state, `accept in status ${state.status}`);
      if (accept.ref !== state.offer.id) return reject(state, "accept.ref names a different offer");
      if (accept.from === state.offer.from) return reject(state, "cannot accept own offer");
      if (nowMs >= state.offer.expiresMs) return reject(state, "offer has expired");
      const expected = contractId(state.offer, {
        from: accept.from, ref: accept.ref, statement: accept.statement, paymentKey: accept.paymentKey, nonce: accept.nonce,
      });
      if (accept.contract !== expected) return reject(state, "contract id mismatch");
      if (state.offer.lock === "point" && accept.paymentKey === undefined) return reject(state, "point locks require the acceptor's paymentKey");
      if (!isValidStatement(state.offer.lock, accept.statement)) return reject(state, `statement does not fit a ${state.offer.lock} lock`);
      const acceptorIsPayer = state.offer.role === "payee";
      return {
        ok: true,
        state: {
          ...state,
          status: "accepted",
          contract: accept.contract,
          statement: accept.statement,
          payerDid: acceptorIsPayer ? accept.from : state.payerDid,
          payeeDid: acceptorIsPayer ? state.payeeDid : accept.from,
          payerKey: acceptorIsPayer ? accept.paymentKey : state.payerKey,
          payeeKey: acceptorIsPayer ? state.payeeKey : accept.paymentKey,
        },
      };
    }

    case "lock":
      if (state.status !== "accepted") return reject(state, `lock in status ${state.status}`);
      if (frame.contract !== state.contract) return reject(state, "lock names a different contract");
      if (frame.from !== state.payerDid) return reject(state, "only the payer locks");
      if (nowMs >= state.offer.refundAfterMs) return reject(state, "refund window is already open");
      if (!tclk1OfferIncludesRail(state.offer.rails, frame.rail)) return reject(state, `rail ${frame.rail} was not offered`);
      return { ok: true, state: { ...state, status: "locked", rail: frame.rail, railRef: frame.ref, presig: frame.presig } };

    case "reveal":
      if (state.status !== "locked") return reject(state, `reveal in status ${state.status}`);
      if (frame.contract !== state.contract) return reject(state, "reveal names a different contract");
      if (frame.ref !== undefined && frame.ref !== state.railRef) return reject(state, "reveal names a different rail ref");
      if (frame.from !== state.payeeDid) return reject(state, "only the payee reveals");
      if (nowMs >= state.offer.refundAfterMs) return reject(state, "refund window is open");
      if (!verifySecret(state.offer.lock, state.statement!, frame.secret)) return reject(state, "secret does not open the statement");
      return { ok: true, state: { ...state, status: "claimed", secret: frame.secret } };

    case "refund":
      if (state.status !== "locked") return reject(state, `refund in status ${state.status}`);
      if (frame.contract !== state.contract) return reject(state, "refund names a different contract");
      if (frame.ref !== undefined && frame.ref !== state.railRef) return reject(state, "refund names a different rail ref");
      if (frame.from !== state.payerDid) return reject(state, "only the payer refunds");
      if (nowMs < state.offer.refundAfterMs) return reject(state, "refund window not open yet");
      return { ok: true, state: { ...state, status: "refunded" } };

    case "cancel":
      if (state.status !== "proposed" && state.status !== "accepted") return reject(state, `cancel in status ${state.status}`);
      if (state.status === "accepted" && frame.contract !== state.contract) return reject(state, "cancel names a different contract");
      if (!isParty(state, frame.from)) return reject(state, "cancel from a non-party");
      return { ok: true, state: { ...state, status: "cancelled" } };

    case "receipt":
      if (!TCLK_TERMINAL_STATUSES.has(state.status)) return reject(state, "receipt before a terminal status");
      if (frame.contract !== state.contract) return reject(state, "receipt names a different contract");
      if (!isParty(state, frame.from)) return reject(state, "receipt from a non-party");
      if (frame.outcome !== state.status) return reject(state, `receipt outcome ${frame.outcome} does not match ${state.status}`);
      if (frame.rail !== undefined && state.rail !== undefined && frame.rail !== state.rail) {
        return reject(state, `receipt rail ${frame.rail} does not match contract rail ${state.rail}`);
      }
      if (frame.ref !== undefined && state.railRef !== undefined && frame.ref !== state.railRef) {
        return reject(state, "receipt ref does not match contract railRef");
      }
      if (state.status === "cancelled" && (frame.rail !== undefined || frame.ref !== undefined)) {
        return reject(state, "receipt on cancelled contract cannot name a settlement rail");
      }
      return { ok: true, state };

    case "heartbeat":
      if (state.status !== "accepted" && state.status !== "locked") return reject(state, `heartbeat in status ${state.status}`);
      if (frame.contract !== state.contract) return reject(state, "heartbeat names a different contract");
      if (!isParty(state, frame.from)) return reject(state, "heartbeat from a non-party");
      return { ok: true, state };
  }
}
