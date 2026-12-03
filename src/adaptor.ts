// SPDX-License-Identifier: Apache-2.0
// UNAUDITED reference single-signer Schnorr adaptor signature over secp256k1 (PTLC bridge).

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hexToU8a, u8aConcat, u8aToHex } from "./hex.js";

const P256 = secp256k1.Point;
type Point = ReturnType<typeof P256.fromBytes>;
const N: bigint = P256.CURVE().n;
const mod = (a: bigint): bigint => ((a % N) + N) % N;

function toScalar(hex: string): bigint {
  const v = BigInt(u8aToHex(hexToU8a(hex)));
  if (v === 0n || v >= N) throw new Error("scalar is zero / out of range");
  return v;
}

const scalarHex = (v: bigint): string => "0x" + mod(v).toString(16).padStart(64, "0");
const pointHex = (p: Point): string => u8aToHex(p.toBytes(true));
const asBytes = (msg: string | Uint8Array): Uint8Array => (typeof msg === "string" ? hexToU8a(msg) : msg);
const challenge = (R: Point, P: Point, msg: Uint8Array): bigint =>
  mod(BigInt(u8aToHex(sha256(u8aConcat(R.toBytes(true), P.toBytes(true), msg)))));

export interface PreSignature { nonce: string; s: string; }
export interface Signature { nonce: string; s: string; }

export function getPublicKey(secretKey: string): string | null {
  try { return pointHex(P256.BASE.multiply(toScalar(secretKey))); } catch { return null; }
}

export function preSign(secretKey: string, msg: string | Uint8Array, statement: string): PreSignature | null {
  try {
    const d = toScalar(secretKey);
    const P = P256.BASE.multiply(d);
    const r = mod(BigInt(u8aToHex(secp256k1.utils.randomSecretKey())));
    const Rhat = P256.BASE.multiply(r);
    const T = P256.fromBytes(hexToU8a(statement));
    const e = challenge(Rhat.add(T), P, asBytes(msg));
    return { nonce: pointHex(Rhat), s: scalarHex(r + e * d) };
  } catch {
    return null;
  }
}

export function adapt(pre: PreSignature, witness: string): Signature | null {
  try {
    const t = toScalar(witness);
    const R = P256.fromBytes(hexToU8a(pre.nonce)).add(P256.BASE.multiply(t));
    return { nonce: pointHex(R), s: scalarHex(toScalar(pre.s) + t) };
  } catch {
    return null;
  }
}

export function extractWitness(pre: PreSignature, sig: Signature): string | null {
  try {
    const diff = mod(toScalar(sig.s) - toScalar(pre.s));
    return diff === 0n ? null : scalarHex(diff);
  } catch {
    return null;
  }
}

export function verifyPreSignature(publicKey: string, msg: string | Uint8Array, statement: string, pre: PreSignature): boolean {
  try {
    const P = P256.fromBytes(hexToU8a(publicKey));
    const Rhat = P256.fromBytes(hexToU8a(pre.nonce));
    const T = P256.fromBytes(hexToU8a(statement));
    const e = challenge(Rhat.add(T), P, asBytes(msg));
    return P256.BASE.multiply(toScalar(pre.s)).equals(Rhat.add(P.multiply(e)));
  } catch {
    return false;
  }
}

export function verifySignature(publicKey: string, msg: string | Uint8Array, sig: Signature): boolean {
  try {
    const P = P256.fromBytes(hexToU8a(publicKey));
    const R = P256.fromBytes(hexToU8a(sig.nonce));
    const e = challenge(R, P, asBytes(msg));
    return P256.BASE.multiply(toScalar(sig.s)).equals(R.add(P.multiply(e)));
  } catch {
    return false;
  }
}
