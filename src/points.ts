// SPDX-License-Identifier: Apache-2.0
// secp256k1 PTLC point locks matching on-chain Predicate::Point.

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hexToU8a, isHex, randomU8a, u8aToHex } from "./hex.js";

export const SECP256K1_N = BigInt("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
export interface PointLock { witness: string; statement: string; }

export function pointLockFromWitness(witness: string | Uint8Array): PointLock {
  const y = typeof witness === "string" ? hexToU8a(witness) : witness;
  if (y.length !== 32) throw new Error(`PTLC witness must be 32 bytes, got ${y.length}`);
  const scalar = BigInt(u8aToHex(y));
  if (scalar === 0n || scalar >= SECP256K1_N) throw new Error("PTLC witness is not a scalar in [1, n)");
  return { witness: u8aToHex(y), statement: u8aToHex(secp256k1.Point.BASE.multiply(scalar).toBytes(true)) };
}

export function generatePointLock(): PointLock {
  for (;;) {
    try { return pointLockFromWitness(randomU8a(32)); } catch { /* retry out-of-range tail */ }
  }
}

export function verifyPointWitness(statement: string, witness: string | Uint8Array): boolean {
  try { return pointLockFromWitness(witness).statement.toLowerCase() === statement.toLowerCase(); } catch { return false; }
}

export function isValidPointStatement(statement: string): boolean {
  if (!isHex(statement)) return false;
  const bytes = hexToU8a(statement);
  if (bytes.length !== 33 || (bytes[0] !== 0x02 && bytes[0] !== 0x03)) return false;
  try { secp256k1.Point.fromBytes(bytes); return true; } catch { return false; }
}
