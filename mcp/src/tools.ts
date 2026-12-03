// SPDX-License-Identifier: Apache-2.0
// Stateless, non-custodial tclk/1 MCP tool handlers.

import {
  decodeFrame, dealRoom, encodeFrame, foldTranscript, generateHashLock, generatePointLock,
  makeAccept, makeHeartbeat, makeOffer, normalizeRailId, schnorrAdaptor, stateNote,
  transcriptRecord, tryDecodeFrame, verifySecret,
  type ContractState, type JobRef, type LockKind, type OfferFrame, type PresigRef,
  type TclkFrame, type TranscriptRecord,
} from "@flop-labs/tclk";

import { canonicalMessage, loadSigner, nextNonce, sweep, type Signer } from "./signing.js";
import { createClient, DEFAULT_TECHNOCORE_URL, type FetchLike, type TechnocoreClient } from "./technocore.js";

export interface TclkEnv {
  TECHNOCORE_SIGNING_KEY?: string;
  TCLK_PAYMENT_KEY?: string;
  TECHNOCORE_URL?: string;
}
export interface HandlerOptions { env?: TclkEnv; fetch?: FetchLike; }

export interface MakeOfferInput {
  from: string; role: "payer" | "payee"; amount: string; asset: string; lock: LockKind;
  rails: string[]; claimByMs: number; refundAfterMs: number; expiresMs: number;
  paymentKey?: string; job?: JobRef; nonce?: string;
}
export interface AcceptOfferInput { offer: string; from: string; paymentKey?: string; nonce?: string; }
export interface PostFrameInput { room: string; line: string; did?: string; sig?: string; nonce?: number | string; }

function fail(msg: string): never { throw new Error(`tclk-mcp: ${msg}`); }
const built = (frame: TclkFrame) => ({ frame, line: encodeFrame(frame) });
const errorMessage = (e: unknown): string => (e instanceof Error ? e.message : String(e));

function normalizeScalar(spec: string, name: string): string {
  const trimmed = spec.trim();
  if (!/^(?:0x)?[0-9a-fA-F]{64}$/.test(trimmed)) fail(`${name} must be a 32-byte scalar as 64 hex characters`);
  return `0x${(trimmed.startsWith("0x") ? trimmed.slice(2) : trimmed).toLowerCase()}`;
}

function asOffer(line: string): OfferFrame {
  const frame = decodeFrame(line);
  if (frame.type !== "offer") fail(`expected an offer line, got a ${frame.type} frame`);
  return frame;
}

export function createHandlers(options: HandlerOptions = {}) {
  const env = options.env ?? (process.env as TclkEnv);
  const technocoreUrl = env.TECHNOCORE_URL?.trim() || DEFAULT_TECHNOCORE_URL;
  const client: TechnocoreClient = createClient({ baseUrl: technocoreUrl, fetch: options.fetch });
  const signer: Signer | null = env.TECHNOCORE_SIGNING_KEY?.trim() ? loadSigner(env.TECHNOCORE_SIGNING_KEY) : null;
  const paymentKey: string | null = env.TCLK_PAYMENT_KEY?.trim()
    ? normalizeScalar(env.TCLK_PAYMENT_KEY, "TCLK_PAYMENT_KEY")
    : null;

  function paymentPublicKey(): string | null {
    if (paymentKey === null) return null;
    const pub = schnorrAdaptor.getPublicKey(paymentKey);
    if (pub === null) fail("TCLK_PAYMENT_KEY is not a valid secp256k1 scalar");
    return pub;
  }

  return {
    tclk_make_offer(input: MakeOfferInput) {
      return {
        ...built(makeOffer(input)),
        dealNote:
          "The contract id does not exist yet: it is fixed by the accept frame, which " +
          "binds this whole offer to the acceptor's statement. Derive the deal room and " +
          "state note from the accept, not from this offer id.",
      };
    },

    tclk_accept_offer(input: AcceptOfferInput) {
      const offer = asOffer(input.offer);
      const acceptorKey = input.paymentKey ?? (offer.lock === "point" ? (paymentPublicKey() ?? undefined) : undefined);
      if (offer.lock === "point" && acceptorKey === undefined) {
        fail("this offer is a point lock, which requires the acceptor's paymentKey: pass `paymentKey` (33-byte SEC1 hex) or set TCLK_PAYMENT_KEY");
      }
      const { statement, secret } =
        offer.lock === "hash"
          ? (({ hash, preimage }) => ({ statement: hash, secret: preimage }))(generateHashLock())
          : (({ statement, witness }) => ({ statement, secret: witness }))(generatePointLock());
      const frame = makeAccept(offer, { from: input.from, statement, paymentKey: acceptorKey, nonce: input.nonce });
      return {
        ...built(frame),
        contract: frame.contract,
        statement,
        secret,
        dealRoom: dealRoom(frame.contract),
        stateNote: stateNote(frame.contract),
        warning:
          "keep `secret` private until reveal — it is minted here, returned once, and " +
          "never persisted by this server. Revealing it early lets anyone claim.",
      };
    },

    tclk_make_lock: (input: { from: string; contract: string; rail: string; ref: string; presig?: PresigRef }) =>
      built({ type: "lock", ...input, rail: normalizeRailId(input.rail) }),
    tclk_make_reveal: (input: { from: string; contract: string; ref: string; secret: string }) =>
      built({ type: "reveal", ...input }),
    tclk_make_refund: (input: { from: string; contract: string; ref: string; reason?: string }) =>
      built({ type: "refund", ...input }),
    tclk_make_cancel: (input: { from: string; contract: string; reason?: string }) =>
      built({ type: "cancel", ...input }),
    tclk_make_receipt: (input: { from: string; contract: string; outcome: "claimed" | "refunded" | "cancelled"; rail?: string; ref?: string }) =>
      built({ type: "receipt", ...input, rail: input.rail === undefined ? undefined : normalizeRailId(input.rail) }),
    tclk_make_heartbeat: (input: { from: string; contract: string; nonce?: string; note?: string }) =>
      built(makeHeartbeat(input)),

    tclk_decode(input: { line: string }) {
      const frame = tryDecodeFrame(input.line);
      if (frame !== null) return { ok: true as const, frame };
      try {
        decodeFrame(input.line);
      } catch (error) {
        return { ok: false as const, error: errorMessage(error) };
      }
      return { ok: false as const, error: "tclk: frame did not decode" };
    },

    tclk_apply_transcript(input: { records: TranscriptRecord[] }) {
      const folded = foldTranscript(input.records);
      if (folded.state === null) {
        const offerFailure = folded.steps.find((s) => s.type === "offer" && !s.ok);
        fail(
          offerFailure?.reason === undefined
            ? "transcript contains no authenticated offer frame to open a contract from"
            : `no contract could be opened: ${offerFailure.reason}`,
        );
      }
      const open: ContractState = folded.state;
      return {
        status: open.status,
        contract: open.contract ?? null,
        offerId: open.offer.id,
        parties: {
          payer: open.payerDid ?? null,
          payee: open.payeeDid ?? null,
          payerKey: open.payerKey ?? null,
          payeeKey: open.payeeKey ?? null,
        },
        statement: open.statement ?? null,
        rail: open.rail ?? null,
        railRef: open.railRef ?? null,
        secretRevealed: open.secret !== undefined,
        steps: folded.steps,
      };
    },

    tclk_verify_secret: (input: { lock: LockKind; statement: string; secret: string }) =>
      ({ valid: verifySecret(input.lock, input.statement, input.secret) }),

    tclk_adaptor_presign(input: { msg: string; statement: string }) {
      if (paymentKey === null) {
        return {
          ok: false as const,
          error: "no payment key",
          hint:
            "set TCLK_PAYMENT_KEY to a 32-byte secp256k1 scalar (64 hex characters) in " +
            "this server's environment, then retry. This server never accepts a secret " +
            "key as a tool argument.",
        };
      }
      const presig = schnorrAdaptor.preSign(paymentKey, input.msg, input.statement);
      return presig === null
        ? { ok: false as const, error: "pre-sign failed: malformed msg or statement" }
        : { ok: true as const, presig, publicKey: paymentPublicKey() };
    },

    tclk_adaptor_adapt(input: { presig: PresigRef; witness: string }) {
      const signature = schnorrAdaptor.adapt(input.presig, input.witness);
      return signature === null
        ? { ok: false as const, error: "adapt failed: malformed pre-signature or witness" }
        : { ok: true as const, signature };
    },

    tclk_adaptor_extract(input: { presig: PresigRef; signature: PresigRef }) {
      const witness = schnorrAdaptor.extractWitness(input.presig, input.signature);
      return witness === null
        ? { ok: false as const, error: "extract failed: malformed pre-signature or signature" }
        : { ok: true as const, witness };
    },

    tclk_adaptor_verify(input: { publicKey: string; msg: string; statement?: string; presig?: PresigRef; signature?: PresigRef }) {
      if ((input.presig === undefined) === (input.signature === undefined)) {
        fail("pass exactly one of `presig` (with `statement`) or `signature`");
      }
      if (input.presig !== undefined) {
        if (input.statement === undefined) fail("verifying a pre-signature needs `statement`");
        return {
          kind: "presignature" as const,
          valid: schnorrAdaptor.verifyPreSignature(input.publicKey, input.msg, input.statement, input.presig),
        };
      }
      return { kind: "signature" as const, valid: schnorrAdaptor.verifySignature(input.publicKey, input.msg, input.signature!) };
    },

    async tclk_post_frame(input: PostFrameInput) {
      decodeFrame(input.line);
      const text = sweep(input.line);
      if (text !== input.line) fail("frame line does not survive the single-line sweep");

      const supplied = [input.did, input.sig, input.nonce].filter((v) => v !== undefined).length;
      if (supplied > 0 && supplied < 3) fail("pass all three of `did`, `sig` and `nonce`, or none of them");

      if (input.nonce !== undefined) {
        const isSafe = typeof input.nonce === "number" && Number.isSafeInteger(input.nonce) && input.nonce >= 0;
        const isDecimal = typeof input.nonce === "string" && /^[0-9]{1,19}$/.test(input.nonce);
        if (!isSafe && !isDecimal) fail("`nonce` must be a non-negative safe integer or a 1-19 decimal digit string");
      }

      if (supplied === 3) {
        const response = await client.postSigned(input.room, { did: input.did!, sig: input.sig!, nonce: input.nonce!, text });
        return { posted: true as const, tier: "caller-signed", room: input.room, did: input.did!, nonce: input.nonce!, response };
      }

      const nonce = nextNonce();
      if (signer !== null) {
        const response = await client.postSigned(input.room, {
          did: signer.did,
          sig: signer.sign(canonicalMessage(input.room, nonce, text)),
          nonce,
          text,
        });
        return { posted: true as const, tier: "server-signed", room: input.room, did: signer.did, nonce, response };
      }

      return {
        posted: false as const,
        reason: "no signing identity",
        room: input.room,
        nonce,
        canonical: canonicalMessage(input.room, nonce, text),
        text,
        hint:
          "Sign `canonical` exactly, as UTF-8, with Ed25519; encode the 64-byte signature " +
          "as unpadded base64url; then call tclk_post_frame again with `did`, `sig` and " +
          `this \`nonce\` (${nonce}). Or set TECHNOCORE_SIGNING_KEY on this server.`,
      };
    },

    async tclk_read_room(input: { room: string; since?: number; full?: boolean }) {
      if (input.full === true) {
        if (input.since !== undefined) fail("`since` cannot be combined with a full room export");
        const records = await client.exportRoom(input.room);
        return { room: input.room, source: "export" as const, records, count: records.length, lastSeq: records.at(-1)?.seq ?? null };
      }

      const view = await client.readRoom(input.room, input.since);
      const records: TranscriptRecord[] = [];
      const malformed: { seq: number | null; reason: string }[] = [];
      for (const message of view.messages) {
        try {
          records.push(transcriptRecord(input.room, message));
        } catch (error) {
          const seq =
            message !== null && typeof message === "object" && Number.isSafeInteger((message as { seq?: unknown }).seq)
              ? (message as { seq: number }).seq
              : null;
          malformed.push({ seq, reason: errorMessage(error).replace(/^tclk: /, "") });
        }
      }
      return { room: input.room, source: "window" as const, records, malformed, count: records.length, lastSeq: view.last_seq };
    },

    tclk_whoami() {
      const notes: string[] = [];
      if (signer === null) notes.push("no signing key: set TECHNOCORE_SIGNING_KEY to post signed frames");
      if (paymentKey === null) notes.push("no payment key: set TCLK_PAYMENT_KEY to make adaptor pre-signatures");
      return { technocoreUrl, did: signer?.did ?? null, paymentPublicKey: paymentPublicKey(), notes };
    },
  };
}

export type Handlers = ReturnType<typeof createHandlers>;
