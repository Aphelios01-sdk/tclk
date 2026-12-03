// SPDX-License-Identifier: Apache-2.0
// Total mappings from tclk/1 status to A2A task states and Virtuals ACP phases.

import type { JobRef } from "./frames.js";
import type { TclkStatus } from "./machine.js";

export type A2ATaskState = "submitted" | "working" | "input-required" | "completed" | "canceled" | "failed" | "rejected" | "auth-required" | "unknown";
export type AcpPhase = "request" | "negotiation" | "transaction" | "evaluation" | "completed" | "rejected";

const A2A_MAP: Record<TclkStatus, A2ATaskState> = {
  proposed: "submitted", accepted: "submitted", locked: "working",
  claimed: "completed", refunded: "failed", cancelled: "canceled",
};
const ACP_MAP: Record<TclkStatus, AcpPhase> = {
  proposed: "request", accepted: "negotiation", locked: "transaction",
  claimed: "completed", refunded: "rejected", cancelled: "rejected",
};

export const tclkStatusToA2A = (status: TclkStatus): A2ATaskState => A2A_MAP[status];
export const tclkStatusToAcpPhase = (status: TclkStatus): AcpPhase => ACP_MAP[status];
export const a2aJob = (taskId: string, contextId?: string): JobRef =>
  contextId === undefined ? { proto: "a2a", id: taskId } : { proto: "a2a", id: taskId, context: contextId };
export const acpJob = (jobId: string | number): JobRef => ({ proto: "acp", id: String(jobId) });
