// SPDX-License-Identifier: Apache-2.0
// Hash lock primitives, unified secret verification, and payee deadline guards.

import { sha256 } from "@noble/hashes/sha2.js";
import { hexToU8a, randomU8a, u8aToHex } from "./hex.js";
import { verifyPointWitness } from "./points.js";
import type { LockKind } from "./frames.js";

export interface HashLock { preimage: string; hash: string; }

export function hashLockFromPreimage(preimage: string | Uint8Array): HashLock {
  const p = typeof preimage === "string" ? hexToU8a(preimage) : preimage;
  if (p.length !== 32) throw new Error(`tclk: hash-lock preimage must be 32 bytes, got ${p.length}`);
  return { preimage: u8aToHex(p), hash: u8aToHex(sha256(p)) };
}

export const generateHashLock = (): HashLock => hashLockFromPreimage(randomU8a(32));

export function verifyHashPreimage(hash: string, preimage: string | Uint8Array): boolean {
  try { return hashLockFromPreimage(preimage).hash === hash.toLowerCase(); } catch { return false; }
}

export function verifySecret(lock: LockKind, statement: string, secret: string | Uint8Array): boolean {
  if (lock === "hash") return verifyHashPreimage(statement, secret);
  return lock === "point" && verifyPointWitness(statement, secret);
}

export function validateDeadlines(
  offer: { claimByMs: number; refundAfterMs: number },
  nowMs: number,
  minClaimWindowMs: number,
  minRefundGapMs: number,
): boolean {
  if (
    !Number.isSafeInteger(offer.claimByMs) || offer.claimByMs <= 0 ||
    !Number.isSafeInteger(offer.refundAfterMs) || offer.refundAfterMs <= 0 ||
    !Number.isFinite(nowMs) || nowMs < 0 ||
    !Number.isFinite(minClaimWindowMs) || minClaimWindowMs < 1 ||
    !Number.isFinite(minRefundGapMs) || minRefundGapMs < 1
  ) return false;
  return offer.claimByMs - nowMs >= minClaimWindowMs && offer.refundAfterMs - offer.claimByMs >= minRefundGapMs;
}
