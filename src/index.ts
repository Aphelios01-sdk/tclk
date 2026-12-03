// SPDX-License-Identifier: Apache-2.0
export {
  TCLK_VERSION, TCLK_PREFIX, TCLK_DOMAIN, MAX_FRAME_CHARS,
  canonicalJson, offerId, contractId, isValidStatement, validateFrame,
  makeOffer, makeAccept, makeHeartbeat, isTclkLine, encodeFrame, decodeFrame, tryDecodeFrame,
} from "./frames.js";
export type {
  LockKind, JobRef, OfferFields, OfferFrame, AcceptFrame, AcceptCore, PresigRef,
  LockFrame, RevealFrame, RefundFrame, CancelFrame, ReceiptFrame, HeartbeatFrame, TclkFrame,
} from "./frames.js";

export { CANONICAL_RAIL_IDS, normalizeRailId, normalizeRailIds, railSetsMatch, matchingRails, offerIncludesRail } from "./rails.js";
export type { CanonicalRailId } from "./rails.js";
export { hashLockFromPreimage, generateHashLock, verifyHashPreimage, verifySecret, validateDeadlines } from "./locks.js";
export type { HashLock } from "./locks.js";
export { TCLK_TERMINAL_STATUSES, openContract, applyFrame } from "./machine.js";
export type { TclkStatus, ContractState, StepResult } from "./machine.js";
export { verifyTranscriptRecord, transcriptRecord, parseTranscriptExport, parseRecordJson, findContractHandshake, foldTranscript } from "./transcript.js";
export type { TranscriptRecord, TranscriptRecordVerification, TranscriptStep, TranscriptFoldResult, ContractHandshake } from "./transcript.js";
export { lockTerms, MemoryRail } from "./rail.js";
export type { LockTerms, SettlementRail } from "./rail.js";
export { PaperRail, MemoryNoteStore, PAPER_RECORD_PREFIX, encodePaperRecord, decodePaperRecord, paperNote } from "./paper-rail.js";
export type { NoteStore, PaperStatus, PaperRecord } from "./paper-rail.js";
export { OFFER_ROOM, capabilityToken, parseCapabilityToken, dealRoom, stateNote, stateNoteValue, parseStateNoteValue } from "./technocore.js";
export { generateSalt, voteCommitment, verifyVoteCommitment, splitSecret, combineSecret, splitWitness, combineWitness } from "./commitments.js";
export { tclkStatusToA2A, tclkStatusToAcpPhase, a2aJob, acpJob } from "./interop.js";
export type { AcpPhase, A2ATaskState } from "./interop.js";
export { generatePointLock, pointLockFromWitness, verifyPointWitness, isValidPointStatement } from "./points.js";
export type { PointLock } from "./points.js";
export * as schnorrAdaptor from "./adaptor.js";
