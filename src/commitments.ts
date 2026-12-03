// SPDX-License-Identifier: Apache-2.0
// Commit-reveal vote commitments and n-of-n secret/witness splitting (SPEC §8.2, §8.3).

import { sha256 } from "@noble/hashes/sha2.js";
import { TCLK_DOMAIN } from "./frames.js";
import { hexToU8a, randomU8a, stringToU8a, u8aToHex } from "./hex.js";
import { SECP256K1_N } from "./points.js";

const HEX32 = /^0x[0-9a-f]{64}$/;

function requireSecret(value: string, name: string): Uint8Array {
  if (!HEX32.test(value)) throw new Error(`tclk: ${name} must be 32 bytes of 0x-hex`);
  return hexToU8a(value);
}

function requireParts(parts: number): void {
  if (!Number.isInteger(parts) || parts < 2) throw new Error("tclk: a split needs at least 2 parts");
}

function scalar(value: string, name: string): bigint {
  requireSecret(value, name);
  const v = BigInt(value);
  if (v <= 0n || v >= SECP256K1_N) throw new Error(`tclk: ${name} is not a scalar in [1, n)`);
  return v;
}

export const generateSalt = (): string => u8aToHex(randomU8a(32));

export function voteCommitment(contract: string, verdict: string, salt: string): string {
  if (!HEX32.test(contract)) throw new Error("tclk: contract must be a 0x-hex contract id");
  if (verdict.length === 0) throw new Error("tclk: verdict must not be empty");
  if (verdict.includes("|")) throw new Error("tclk: verdict must not contain '|'");
  requireSecret(salt, "salt");
  return u8aToHex(sha256(stringToU8a(`${TCLK_DOMAIN}|commit|${contract}|${verdict}|${salt}`)));
}

export function verifyVoteCommitment(commitment: string, contract: string, verdict: string, salt: string): boolean {
  try { return voteCommitment(contract, verdict, salt) === commitment.toLowerCase(); } catch { return false; }
}

export function splitSecret(preimage: string, parts: number): string[] {
  const last = requireSecret(preimage, "preimage").slice();
  requireParts(parts);
  const shares: Uint8Array[] = [];
  for (let i = 0; i < parts - 1; i += 1) {
    const share = randomU8a(32);
    for (let b = 0; b < 32; b += 1) last[b] ^= share[b];
    shares.push(share);
  }
  shares.push(last);
  return shares.map(u8aToHex);
}

export function combineSecret(shares: readonly string[]): string {
  requireParts(shares.length);
  const out = new Uint8Array(32);
  for (const share of shares) {
    const bytes = requireSecret(share, "share");
    for (let b = 0; b < 32; b += 1) out[b] ^= bytes[b];
  }
  return u8aToHex(out);
}

export function splitWitness(witness: string, parts: number): string[] {
  const y = scalar(witness, "witness");
  requireParts(parts);
  for (;;) {
    const shares: bigint[] = [];
    let sum = 0n;
    for (let i = 0; i < parts - 1; i += 1) {
      const s = BigInt(u8aToHex(randomU8a(32))) % SECP256K1_N;
      shares.push(s);
      sum = (sum + s) % SECP256K1_N;
    }
    shares.push((((y - sum) % SECP256K1_N) + SECP256K1_N) % SECP256K1_N);
    if (shares.every((s) => s > 0n && s < SECP256K1_N)) {
      return shares.map((s) => "0x" + s.toString(16).padStart(64, "0"));
    }
  }
}

export function combineWitness(shares: readonly string[]): string {
  requireParts(shares.length);
  let sum = 0n;
  for (const share of shares) sum = (sum + scalar(share, "share")) % SECP256K1_N;
  if (sum === 0n) throw new Error("tclk: shares sum to zero, which is not a valid witness");
  return "0x" + sum.toString(16).padStart(64, "0");
}
