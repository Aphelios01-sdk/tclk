// SPDX-License-Identifier: Apache-2.0
// Stateless streamable-HTTP MCP server for Cloudflare Workers (POST /mcp). No custody, no request logging.

import { createHandlers, type TclkEnv } from "../../src/tools.js";
import type { FetchLike } from "../../src/technocore.js";
import {
  INSTRUCTIONS,
  LATEST_PROTOCOL_VERSION,
  PROTOCOL_VERSIONS,
  SERVER_INFO,
  TOOLS,
  type ManifestTool,
} from "./tool-manifest.generated.js";

export interface Env {
  TECHNOCORE_URL?: string;
}

const MCP_PATH = "/mcp";
const MAX_BODY_BYTES = 1_048_576;
const CUSTODY_BINDINGS = ["TECHNOCORE_SIGNING_KEY", "TCLK_PAYMENT_KEY"] as const;

type JsonRpcId = string | number | null;
const [PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR] =
  [-32700, -32600, -32601, -32602, -32603] as const;

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: JsonRpcId;
  method: string;
  params?: unknown;
}

const jsonResponse = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

const rpcError = (id: JsonRpcId, code: number, message: string, status = 200) =>
  jsonResponse({ jsonrpc: "2.0", id, error: { code, message } }, status);

const rpcResult = (id: JsonRpcId, result: unknown) =>
  jsonResponse({ jsonrpc: "2.0", id, result });

const WORKER_DESCRIPTIONS: Record<string, string> = {
  tclk_post_frame:
    "Append a frame line to a technocore room over the signed lane. Supply did+sig+nonce " +
    "to pass your own signature through, or call without them to get back the signing " +
    "challenge — the exact canonical string and a usable nonce — and sign it yourself. " +
    "This hosted server holds no signing key and cannot be given one: it serves many " +
    "callers, so an identity here would sign for whoever called it. Server-side signing " +
    "exists only in the stdio build.",
  tclk_adaptor_presign:
    "PTLC: pre-sign a rail claim message under a point statement. NOT AVAILABLE on this " +
    "hosted server, which holds no payment key and will not take one as an argument — " +
    "pre-signing is done with your own key, in the stdio build or client-side. Calling it " +
    "returns that as a structured error. The other three adaptor tools (adapt, extract, " +
    "verify) take public inputs only and work here normally.",
};

const STDIO_PAYMENT_KEY_HINT = " (or set TCLK_PAYMENT_KEY)";
const WORKER_PAYMENT_KEY_HINT = " (required here: this hosted server holds no payment key)";

function amendSchemaProse(schema: ManifestTool["inputSchema"]): ManifestTool["inputSchema"] {
  const properties = (schema as { properties?: Record<string, unknown> }).properties;
  if (!properties) return schema;
  let touched = false;
  const next: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(properties)) {
    const desc = (value as { description?: unknown }).description;
    if (typeof desc === "string" && desc.includes(STDIO_PAYMENT_KEY_HINT)) {
      next[key] = { ...(value as object), description: desc.replace(STDIO_PAYMENT_KEY_HINT, WORKER_PAYMENT_KEY_HINT) };
      touched = true;
    } else {
      next[key] = value;
    }
  }
  return touched ? { ...schema, properties: next } : schema;
}

const ADVERTISED_TOOLS: readonly ManifestTool[] = TOOLS.map((tool) => ({
  ...tool,
  description: WORKER_DESCRIPTIONS[tool.name] ?? tool.description,
  inputSchema: amendSchemaProse(tool.inputSchema),
}));
const TOOLS_BY_NAME = new Map(ADVERTISED_TOOLS.map((tool) => [tool.name, tool]));

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function jsonTypeOf(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  return typeof v === "number" ? (Number.isInteger(v) ? "integer" : "number") : typeof v;
}

function checkProperty(key: string, prop: Record<string, unknown>, value: unknown): string | null {
  if (Array.isArray(prop.anyOf)) {
    return prop.anyOf.some((b) => isPlainObject(b) && checkProperty(key, b, value) === null)
      ? null
      : `argument \`${key}\` does not match allowed schema`;
  }
  const actual = jsonTypeOf(value);
  if (typeof prop.type === "string" && prop.type !== actual && !(prop.type === "number" && actual === "integer")) {
    return `argument \`${key}\` must be a ${prop.type}, got ${actual}`;
  }
  if (Array.isArray(prop.enum) && !prop.enum.includes(value as never)) {
    return `argument \`${key}\` must be one of ${JSON.stringify(prop.enum)}`;
  }
  if (typeof value === "number") {
    if (typeof prop.minimum === "number" && value < prop.minimum) {
      return `argument \`${key}\` must be >= ${prop.minimum}, got ${value}`;
    }
    if (typeof prop.maximum === "number" && value > prop.maximum) {
      return `argument \`${key}\` must be <= ${prop.maximum}, got ${value}`;
    }
  }
  if (typeof value === "string" && typeof prop.pattern === "string" && !new RegExp(prop.pattern).test(value)) {
    return `argument \`${key}\` must match pattern /${prop.pattern}/`;
  }
  return null;
}

function checkArguments(tool: ManifestTool, args: Record<string, unknown>): string | null {
  const schema = tool.inputSchema;
  for (const key of Array.isArray(schema.required) ? (schema.required as string[]) : []) {
    if (args[key] === undefined) return `missing required argument \`${key}\``;
  }
  const properties = isPlainObject(schema.properties) ? schema.properties : {};
  for (const [key, value] of Object.entries(args)) {
    if (value === undefined) continue;
    const prop = properties[key];
    if (!isPlainObject(prop)) continue;
    const reason = checkProperty(key, prop, value);
    if (reason !== null) return reason;
  }
  return null;
}

type Handlers = ReturnType<typeof createHandlers>;
const toolResult = (value: unknown) => ({ content: [{ type: "text", text: JSON.stringify(value, null, 2) }] });
const toolError = (message: string) => ({ content: [{ type: "text", text: message }], isError: true });

async function postFrame(handlers: Handlers, args: Record<string, unknown>): Promise<unknown> {
  const result = await handlers.tclk_post_frame(args as unknown as Parameters<Handlers["tclk_post_frame"]>[0]);
  if (result.posted) return result;
  return {
    ...result,
    hint:
      "Sign `canonical` exactly, as UTF-8, with Ed25519; encode the 64-byte signature as " +
      "unpadded base64url; then call tclk_post_frame again with `did`, `sig` and this " +
      `\`nonce\` (${result.nonce}). This hosted server cannot sign for you and has no way ` +
      "to be given a key: it serves many callers, so an identity configured here would " +
      "sign whatever any of them asked it to. Server-side signing exists only in the " +
      "stdio build (`npx @flop-labs/tclk-mcp`), beside a single agent, with " +
      "TECHNOCORE_SIGNING_KEY set there.",
  };
}

const PRESIGN_REFUSAL = {
  ok: false,
  error: "pre-signing is not available on a hosted server",
  hint:
    "An adaptor pre-signature is made with the payer's own secp256k1 payment key. This " +
    "deployment holds no such key and will not accept one as a tool argument — it " +
    "serves many callers, and a payment key here would let its operator complete " +
    "adaptor signatures on their deals. Pre-sign where the key is: run the stdio server " +
    "(`npx @flop-labs/tclk-mcp`) with TCLK_PAYMENT_KEY set, or do it client-side with " +
    "`schnorrAdaptor.preSign` from @flop-labs/tclk. Then bring the resulting `presig` " +
    "back here: tclk_adaptor_adapt, tclk_adaptor_extract and tclk_adaptor_verify take " +
    "public inputs only and work on this server.",
};

function correctPaymentKeyRemedy(message: string): string {
  return message.includes("set TCLK_PAYMENT_KEY")
    ? message.replace(/or set TCLK_PAYMENT_KEY\.?$/, "\u2014 this hosted server holds no payment key, so the field is required here.")
    : message;
}

async function callTool(handlers: Handlers, name: string, args: Record<string, unknown>): Promise<unknown> {
  if (name === "tclk_adaptor_presign") return PRESIGN_REFUSAL;
  if (name === "tclk_post_frame") return postFrame(handlers, args);
  const handler = (handlers as unknown as Record<string, (input: unknown) => unknown>)[name];
  if (typeof handler !== "function") throw new Error(`tclk-mcp: no handler for ${name}`);
  if (name !== "tclk_accept_offer") return await handler(args);
  try {
    return await handler(args);
  } catch (error) {
    throw error instanceof Error ? new Error(correctPaymentKeyRemedy(error.message)) : error;
  }
}

async function handleRpc(message: JsonRpcRequest, handlers: Handlers): Promise<Response> {
  const id = message.id ?? null;
  switch (message.method) {
    case "initialize": {
      const requested = isPlainObject(message.params) ? message.params.protocolVersion : undefined;
      const protocolVersion =
        typeof requested === "string" && PROTOCOL_VERSIONS.includes(requested)
          ? requested
          : LATEST_PROTOCOL_VERSION;
      return rpcResult(id, {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
        instructions: INSTRUCTIONS,
      });
    }
    case "ping":
      return rpcResult(id, {});
    case "tools/list":
      return rpcResult(id, { tools: ADVERTISED_TOOLS });
    case "tools/call": {
      if (!isPlainObject(message.params)) return rpcError(id, INVALID_PARAMS, "tools/call requires a params object");
      const { name, arguments: rawArgs } = message.params;
      if (typeof name !== "string") return rpcError(id, INVALID_PARAMS, "tools/call requires a string `name`");
      const tool = TOOLS_BY_NAME.get(name);
      if (!tool) return rpcError(id, INVALID_PARAMS, `unknown tool: ${name}`);
      if (rawArgs !== undefined && !isPlainObject(rawArgs)) return rpcError(id, INVALID_PARAMS, "`arguments` must be an object");
      const args = rawArgs ?? {};
      const reason = checkArguments(tool, args);
      if (reason !== null) return rpcError(id, INVALID_PARAMS, `${name}: ${reason}`);
      try {
        return rpcResult(id, toolResult(await callTool(handlers, name, args)));
      } catch (error) {
        return rpcResult(id, toolError(error instanceof Error ? error.message : String(error)));
      }
    }
    default:
      return rpcError(id, METHOD_NOT_FOUND, `method not found: ${message.method}`);
  }
}

function assertNoCustody(env: Env): Response | null {
  const present = CUSTODY_BINDINGS.filter((name) => (env as Record<string, unknown>)[name] !== undefined);
  if (present.length === 0) return null;
  return jsonResponse(
    {
      error: `this Worker refuses to run with ${present.join(" and ")} bound`,
      detail:
        "A hosted tclk-mcp holds no custody. A signing key here would sign for whoever " +
        "called the URL; a payment key would let this deployment's operator complete " +
        "adaptor pre-signatures on other people's deals. Remove the binding " +
        "(`wrangler secret delete <NAME>`) and redeploy. If you want an identity or a " +
        "payment key, run the stdio server beside your agent, where the key is yours.",
    },
    503,
  );
}

export async function handleRequest(request: Request, env: Env, fetchImpl?: FetchLike): Promise<Response> {
  const custody = assertNoCustody(env);
  if (custody !== null) return custody;

  const url = new URL(request.url);
  if (url.pathname !== MCP_PATH && url.pathname !== `${MCP_PATH}/`) {
    return jsonResponse({ error: `not found: ${url.pathname}; the MCP endpoint is POST /mcp` }, 404);
  }
  if (request.method !== "POST") {
    return jsonResponse({ error: `${request.method} not allowed; this endpoint is POST-only JSON-RPC` }, 405, { allow: "POST" });
  }
  if (!(request.headers.get("content-type") ?? "").toLowerCase().includes("application/json")) {
    return jsonResponse({ error: "content-type must be application/json" }, 415);
  }
  const declared = request.headers.get("content-length");
  if (declared !== null && Number(declared) > MAX_BODY_BYTES) {
    return jsonResponse({ error: `body exceeds ${MAX_BODY_BYTES} bytes` }, 413);
  }

  let body: string;
  try {
    body = await request.text();
  } catch {
    return rpcError(null, PARSE_ERROR, "could not read the request body", 400);
  }
  if (body.length > MAX_BODY_BYTES) {
    return jsonResponse({ error: `body exceeds ${MAX_BODY_BYTES} bytes` }, 413);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return rpcError(null, PARSE_ERROR, "request body is not valid JSON", 400);
  }

  if (Array.isArray(parsed)) return rpcError(null, INVALID_REQUEST, "JSON-RPC batches are not supported", 400);
  if (!isPlainObject(parsed)) return rpcError(null, INVALID_REQUEST, "request body must be a JSON-RPC object", 400);
  if (parsed.jsonrpc !== "2.0") return rpcError(null, INVALID_REQUEST, 'missing or wrong "jsonrpc": "2.0"', 400);
  if (typeof parsed.method !== "string") return rpcError(null, INVALID_REQUEST, "`method` must be a string", 400);
  const { id } = parsed;
  if (id !== undefined && id !== null && typeof id !== "string" && typeof id !== "number") {
    return rpcError(null, INVALID_REQUEST, "`id` must be a string, a number or null", 400);
  }
  if (id === undefined) return new Response(null, { status: 202 });

  try {
    const tclkEnv: TclkEnv = { TECHNOCORE_URL: env.TECHNOCORE_URL };
    return await handleRpc(parsed as unknown as JsonRpcRequest, createHandlers({ env: tclkEnv, fetch: fetchImpl }));
  } catch (error) {
    return rpcError(id ?? null, INTERNAL_ERROR, error instanceof Error ? error.message : "internal error");
  }
}

export default {
  fetch: (request: Request, env: Env): Promise<Response> => handleRequest(request, env),
};
