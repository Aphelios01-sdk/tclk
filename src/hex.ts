// SPDX-License-Identifier: Apache-2.0
// Internal runtime-agnostic byte/hex and Web Crypto helpers.

const HEX_REGEX = /^0x[\da-fA-F]+$/;

export const isHex = (value: unknown): value is string =>
  typeof value === "string" && (value === "0x" || HEX_REGEX.test(value)) && value.length % 2 === 0;

export function u8aToHex(value: Uint8Array): string {
  let out = "0x";
  for (const byte of value) out += byte.toString(16).padStart(2, "0");
  return out;
}

export function hexToU8a(value: string): Uint8Array {
  if (!isHex(value)) {
    const seen = value as unknown;
    throw new Error(`tclk: expected 0x-prefixed even-length hex, got ${typeof seen === "string" ? `${seen.length} chars` : typeof seen}`);
  }
  const body = value.slice(2);
  const out = new Uint8Array(body.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(body.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export const stringToU8a = (value: string): Uint8Array => new TextEncoder().encode(value);

export function u8aConcat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}

export function randomU8a(length: number): Uint8Array {
  if (typeof crypto === "undefined" || typeof crypto.getRandomValues !== "function") {
    throw new Error("tclk: no Web Crypto CSPRNG available (crypto.getRandomValues)");
  }
  return crypto.getRandomValues(new Uint8Array(length));
}
