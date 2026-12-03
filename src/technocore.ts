// SPDX-License-Identifier: Apache-2.0
// Technocore room, capability-token, and sharded state-note naming conventions.

import type { TclkStatus } from "./machine.js";
import { normalizeRailIds } from "./rails.js";

const CONTRACT_ID = /^0x[0-9a-f]{64}$/;
const RAIL_REF = /^[\x21-\x7e]{1,256}$/;
const STATUSES: ReadonlySet<string> = new Set(["proposed", "accepted", "locked", "claimed", "refunded", "cancelled"]);

function requireContractId(contract: string): string {
  if (!CONTRACT_ID.test(contract)) throw new Error(`tclk: malformed contract id: ${contract}`);
  return contract;
}

export const OFFER_ROOM = "tclk-offers";

export function capabilityToken(rails: readonly string[]): string {
  if (rails.length === 0) throw new Error("tclk: capability token needs at least one rail");
  return `tclk1:${normalizeRailIds(rails).join(",")}`;
}

export function parseCapabilityToken(note: string): string[] | null {
  const token = note.split(/\s+/).find((part) => part.startsWith("tclk1:"));
  if (token === undefined) return null;
  try { return normalizeRailIds(token.slice("tclk1:".length).split(",")); } catch { return null; }
}

export const dealRoom = (contract: string): string => `mb-p-tclk-${requireContractId(contract).slice(2, 18)}`;

export function stateNote(contract: string): { ns: string; key: string } {
  const id = requireContractId(contract);
  return { ns: `tclk-${id.slice(2, 4)}`, key: id.slice(4, 18) };
}

export function stateNoteValue(status: TclkStatus, railRef?: string): string {
  if (railRef === undefined) return status;
  if (!RAIL_REF.test(railRef)) throw new Error("tclk: rail ref must be printable ASCII without spaces (max 256 chars)");
  return `${status} ${railRef}`;
}

export function parseStateNoteValue(value: string): { status: TclkStatus; railRef?: string } | null {
  const [status, railRef, ...rest] = value.split(" ");
  if (rest.length > 0 || !STATUSES.has(status)) return null;
  if (railRef === undefined) return { status: status as TclkStatus };
  return RAIL_REF.test(railRef) ? { status: status as TclkStatus, railRef } : null;
}
