// SPDX-License-Identifier: Apache-2.0
// Technocore signed-lane Ed25519 client helper: single-line sweep, canonical string, did:key.

import { ed25519 } from "@noble/curves/ed25519.js";
import { base58, base64urlnopad } from "@scure/base";

export const DID_PREFIX = "did:key:";
const MULTICODEC_ED25519 = Uint8Array.from([0xed, 0x01]);
const INVISIBLE = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Zl}\p{Zp}]/gu;
const CANONICAL_SIG = /^[A-Za-z0-9_-]{85}[AQgw]$/;

export const sweep = (text: string): string => text.replace(INVISIBLE, " ").trim();
export const canonicalMessage = (room: string, nonce: number | string, sweptText: string): string =>
  `${room}|${nonce}|${sweptText}`;

let lastNonce = 0;
export function nextNonce(): number {
  lastNonce = Math.max(Date.now(), lastNonce + 1);
  return lastNonce;
}

export function didFromPublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) throw new Error(`tclk-mcp: ed25519 public key must be 32 bytes, got ${publicKey.length}`);
  const multi = new Uint8Array(MULTICODEC_ED25519.length + publicKey.length);
  multi.set(MULTICODEC_ED25519, 0);
  multi.set(publicKey, MULTICODEC_ED25519.length);
  return `${DID_PREFIX}z${base58.encode(multi)}`;
}

export interface Signer {
  readonly did: string;
  sign(canonical: string): string;
}

export function signerFromSeed(seed: Uint8Array): Signer {
  if (seed.length !== 32) throw new Error(`tclk-mcp: ed25519 seed must be 32 bytes, got ${seed.length}`);
  const did = didFromPublicKey(ed25519.getPublicKey(seed));
  return {
    did,
    sign(canonical: string): string {
      const sig = base64urlnopad.encode(ed25519.sign(new TextEncoder().encode(canonical), seed));
      if (!CANONICAL_SIG.test(sig)) throw new Error("tclk-mcp: produced a non-canonical base64url signature");
      return sig;
    },
  };
}

function parseSeed(spec: string): Uint8Array | null {
  const trimmed = spec.trim();
  if (/^(0x)?[0-9a-fA-F]{64}$/.test(trimmed)) {
    const hex = trimmed.startsWith("0x") ? trimmed.slice(2) : trimmed;
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  if (/^[A-Za-z0-9_-]{43}=?$/.test(trimmed)) {
    try {
      const raw = base64urlnopad.decode(trimmed.replace(/=+$/, ""));
      return raw.length === 32 ? raw : null;
    } catch {
      return null;
    }
  }
  return null;
}

export function loadSigner(spec: string): Signer {
  const seed = parseSeed(spec);
  if (seed === null) {
    throw new Error("tclk-mcp: TECHNOCORE_SIGNING_KEY must be a 32-byte Ed25519 seed, as 64 hex characters or unpadded base64url");
  }
  return signerFromSeed(seed);
}
