// SPDX-License-Identifier: Apache-2.0
// Technocore Lock Protocol (tclk/1) wire frames, canonical encoding, and fail-closed validation.

import { sha256 } from "@noble/hashes/sha2.js";
import { FRAME_FIELDS, TCLK1_RAIL_PATTERN } from "./frame-fields.generated.js";
import { randomU8a, stringToU8a, u8aToHex } from "./hex.js";
import { isValidPointStatement } from "./points.js";
import { normalizeRailId, normalizeRailIds } from "./rails.js";

export const TCLK_VERSION = "tclk/1" as const;
export const TCLK_PREFIX = "tclk1 " as const;
export const TCLK_DOMAIN = "FLOP::tclk::v1" as const;
export const MAX_FRAME_CHARS = 4096;

export type LockKind = "hash" | "point";
export interface JobRef { proto: string; id: string; context?: string; }
export interface PresigRef { nonce: string; s: string; }
export interface AcceptCore { from: string; ref: string; statement: string; paymentKey?: string; nonce: string; }

export interface OfferFields {
  type: "offer"; from: string; role: "payer" | "payee"; amount: string; asset: string;
  lock: LockKind; rails: string[]; claimByMs: number; refundAfterMs: number; expiresMs: number;
  paymentKey?: string; job?: JobRef; nonce: string;
}
export interface OfferFrame extends OfferFields { id: string; }
export interface AcceptFrame extends AcceptCore { type: "accept"; contract: string; }
export interface LockFrame { type: "lock"; from: string; contract: string; rail: string; ref: string; presig?: PresigRef; }
export interface RevealFrame { type: "reveal"; from: string; contract: string; ref?: string; secret: string; }
export interface RefundFrame { type: "refund"; from: string; contract: string; ref?: string; reason?: string; }
export interface CancelFrame { type: "cancel"; from: string; contract: string; reason?: string; }
export interface ReceiptFrame { type: "receipt"; from: string; contract: string; outcome: "claimed" | "refunded" | "cancelled"; rail?: string; ref?: string; }
export interface HeartbeatFrame { type: "heartbeat"; from: string; contract: string; nonce: string; note?: string; }
export type TclkFrame = OfferFrame | AcceptFrame | LockFrame | RevealFrame | RefundFrame | CancelFrame | ReceiptFrame | HeartbeatFrame;

const HEX32 = /^0x[0-9a-f]{64}$/;
const HEX33 = /^0x[0-9a-f]{66}$/;
const DID = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44}$/;
const AMOUNT = /^[1-9][0-9]*$/;
const ASSET = /^[A-Za-z0-9_-]{1,32}$/;
const LEGACY_RAIL = new RegExp(TCLK1_RAIL_PATTERN);
const NONCE = /^[0-9a-f]{8,64}$/;
const SCALAR_HEX = /^0x(?:[0-9a-f]{2}){1,32}$/;

function fail(msg: string): never { throw new Error(`tclk: ${msg}`); }

function requireString(v: unknown, name: string, re?: RegExp): string {
  if (typeof v !== "string" || v.length === 0) fail(`${name} must be a non-empty string`);
  if (re && !re.test(v)) fail(`${name} is malformed: ${v}`);
  return v;
}

function requireMs(v: unknown, name: string): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v <= 0) fail(`${name} must be a positive unix-ms integer`);
  return v;
}

function requireKeys(record: Record<string, unknown>, allowed: ReadonlySet<string>, required: readonly string[]): void {
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) fail(`unknown field on ${String(record.type)}: ${key}`);
  }
  for (const key of required) {
    if (record[key] === undefined) fail(`missing field on ${String(record.type)}: ${key}`);
  }
}

function validateJob(v: unknown): JobRef {
  if (!v || typeof v !== "object" || Array.isArray(v)) fail("job must be an object");
  const job = v as Record<string, unknown>;
  requireKeys({ ...job, type: "job" }, new Set(["type", "proto", "id", "context"]), ["proto", "id"]);
  requireString(job.proto, "job.proto", /^[a-z0-9][a-z0-9._-]{0,31}$/);
  requireString(job.id, "job.id");
  if (job.context !== undefined) requireString(job.context, "job.context");
  return v as JobRef;
}

function validatePaymentKey(v: unknown, name: string): string {
  const key = requireString(v, name, HEX33);
  if (!isValidPointStatement(key)) fail(`${name} is not a valid secp256k1 point`);
  return key;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    const encoded = JSON.stringify(value);
    if (encoded === undefined) fail("frame contains an unsupported value");
    return encoded;
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const rec = value as Record<string, unknown>;
  return `{${Object.keys(rec).sort().filter((k) => rec[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonicalJson(rec[k])}`).join(",")}}`;
}

const toAscii = (json: string): string =>
  json.replace(/[\u0080-\uffff]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`);

const domainHash = (tag: string, payload: string): string =>
  u8aToHex(sha256(stringToU8a(`${TCLK_DOMAIN}|${tag}|${toAscii(payload)}`)));

export const offerId = (fields: OfferFields): string => domainHash("offer", canonicalJson(fields));
export const contractId = (offer: OfferFrame, accept: AcceptCore): string =>
  domainHash("contract", canonicalJson({ offer, accept }));

export function isValidStatement(lock: LockKind, statement: string): boolean {
  if (lock === "hash") return HEX32.test(statement);
  return lock === "point" && HEX33.test(statement) && isValidPointStatement(statement);
}

export function validateFrame(value: unknown): TclkFrame {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail("frame must be an object");
  const frame = value as Record<string, unknown>;
  const type = frame.type as TclkFrame["type"];
  const keys = FRAME_FIELDS[type];
  if (!keys) fail(`unknown frame type: ${String(frame.type)}`);
  requireKeys(frame, new Set(keys.allowed), keys.required);
  requireString(frame.from, "from", DID);
  if (type !== "offer") requireString(frame.contract, "contract", HEX32);

  switch (type) {
    case "offer": {
      if (frame.role !== "payer" && frame.role !== "payee") fail("role must be payer|payee");
      requireString(frame.amount, "amount", AMOUNT);
      requireString(frame.asset, "asset", ASSET);
      if (frame.lock !== "hash" && frame.lock !== "point") fail("lock must be hash|point");
      if (!Array.isArray(frame.rails) || frame.rails.length === 0) fail("rails must be a non-empty array");
      for (const rail of frame.rails) requireString(rail, "rail", LEGACY_RAIL);
      const claimBy = requireMs(frame.claimByMs, "claimByMs");
      const refundAfter = requireMs(frame.refundAfterMs, "refundAfterMs");
      requireMs(frame.expiresMs, "expiresMs");
      if (claimBy >= refundAfter) fail("claimByMs must be strictly before refundAfterMs");
      if (frame.paymentKey !== undefined) validatePaymentKey(frame.paymentKey, "paymentKey");
      if (frame.lock === "point" && frame.paymentKey === undefined) fail("point locks require paymentKey");
      if (frame.job !== undefined) validateJob(frame.job);
      requireString(frame.nonce, "nonce", NONCE);
      const { id: _id, ...fields } = frame as unknown as OfferFrame;
      const expected = offerId(fields);
      if (frame.id !== expected) fail(`offer id mismatch (expected ${expected})`);
      break;
    }
    case "accept":
      requireString(frame.ref, "ref", HEX32);
      requireString(frame.statement, "statement", /^0x(?:[0-9a-f]{64}|[0-9a-f]{66})$/);
      if (frame.paymentKey !== undefined) validatePaymentKey(frame.paymentKey, "paymentKey");
      requireString(frame.nonce, "nonce", NONCE);
      break;
    case "lock":
      requireString(frame.rail, "rail", LEGACY_RAIL);
      requireString(frame.ref, "ref");
      if (frame.presig !== undefined) {
        const presig = frame.presig as Record<string, unknown>;
        if (!presig || typeof presig !== "object" || Array.isArray(presig)) fail("presig must be an object");
        requireKeys({ ...presig, type: "presig" }, new Set(["type", "nonce", "s"]), ["nonce", "s"]);
        requireString(presig.nonce, "presig.nonce", HEX33);
        requireString(presig.s, "presig.s", SCALAR_HEX);
      }
      break;
    case "reveal":
      if (frame.ref !== undefined) requireString(frame.ref, "ref");
      requireString(frame.secret, "secret", HEX32);
      break;
    case "refund":
      if (frame.ref !== undefined) requireString(frame.ref, "ref");
      if (frame.reason !== undefined) requireString(frame.reason, "reason");
      break;
    case "cancel":
      if (frame.reason !== undefined) requireString(frame.reason, "reason");
      break;
    case "receipt":
      if (!["claimed", "refunded", "cancelled"].includes(String(frame.outcome))) fail("outcome must be claimed|refunded|cancelled");
      if (frame.rail !== undefined) requireString(frame.rail, "rail", LEGACY_RAIL);
      if (frame.ref !== undefined) requireString(frame.ref, "ref");
      break;
    case "heartbeat":
      requireString(frame.nonce, "nonce", NONCE);
      if (frame.note !== undefined) requireString(frame.note, "note");
      break;
  }
  return value as TclkFrame;
}

const mintNonce = (nonce?: string): string => nonce ?? u8aToHex(randomU8a(8)).slice(2);

export function makeOffer(fields: Omit<OfferFields, "type" | "nonce" | "rails"> & { rails: readonly string[]; nonce?: string }): OfferFrame {
  const body: OfferFields = { ...fields, type: "offer", rails: normalizeRailIds(fields.rails), nonce: mintNonce(fields.nonce) };
  return validateFrame({ ...body, id: offerId(body) }) as OfferFrame;
}

function requireCanonicalRail(value: string): void {
  const canonical = normalizeRailId(value);
  if (value !== canonical) fail(`non-canonical rail id: ${value}; use ${canonical}`);
}

function validateEmissionRails(frame: TclkFrame): void {
  if (frame.type === "offer") {
    for (const rail of frame.rails) requireCanonicalRail(rail);
    if (new Set(frame.rails).size !== frame.rails.length) fail("rails must not contain duplicates");
  } else if (frame.type === "lock") {
    requireCanonicalRail(frame.rail);
  } else if (frame.type === "receipt" && frame.rail !== undefined) {
    requireCanonicalRail(frame.rail);
  }
}

export function makeHeartbeat(fields: Omit<HeartbeatFrame, "type" | "nonce"> & { nonce?: string }): HeartbeatFrame {
  return validateFrame({ ...fields, type: "heartbeat", nonce: mintNonce(fields.nonce) }) as HeartbeatFrame;
}

export function makeAccept(
  offer: OfferFrame,
  accept: { from: string; statement: string; paymentKey?: string; nonce?: string },
): AcceptFrame {
  validateFrame(offer);
  if (accept.from === offer.from) fail("accept.from must differ from offer.from");
  if (!isValidStatement(offer.lock, accept.statement)) fail(`statement does not fit a ${offer.lock} lock: ${accept.statement}`);
  if (offer.lock === "point" && accept.paymentKey === undefined) fail("point locks require the acceptor's paymentKey");
  const core: AcceptCore = {
    from: accept.from, ref: offer.id, statement: accept.statement,
    paymentKey: accept.paymentKey, nonce: mintNonce(accept.nonce),
  };
  return validateFrame({ type: "accept", ...core, contract: contractId(offer, core) }) as AcceptFrame;
}

export const isTclkLine = (text: string): boolean => text.startsWith(TCLK_PREFIX);

export function encodeFrame(frame: TclkFrame): string {
  const validated = validateFrame(frame);
  validateEmissionRails(validated);
  const line = TCLK_PREFIX + toAscii(canonicalJson(validated));
  if (line.length > MAX_FRAME_CHARS) fail(`frame exceeds the ${MAX_FRAME_CHARS}-char room-message cap (${line.length})`);
  if (!/^[\x20-\x7e]*$/.test(line)) fail("frame line contains non-printable-ASCII characters");
  return line;
}

export function decodeFrame(text: string): TclkFrame {
  if (!isTclkLine(text)) fail("not a tclk/1 line");
  if (text.length > MAX_FRAME_CHARS) fail(`frame exceeds the ${MAX_FRAME_CHARS}-char room-message cap (${text.length})`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text.slice(TCLK_PREFIX.length));
  } catch {
    fail("frame is not valid JSON");
  }
  return validateFrame(parsed);
}

export function tryDecodeFrame(text: string): TclkFrame | null {
  try { return decodeFrame(text); } catch { return null; }
}
