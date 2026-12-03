// SPDX-License-Identifier: Apache-2.0
//
// Write `src/tool-manifest.generated.ts` from the stdio server's own registrations.
//
//     pnpm --filter @flop-labs/tclk-mcp run gen:worker-manifest
//
// Runs against `mcp/dist`, so `pnpm -r --include-workspace-root build` has to have run
// first. The result is committed: `wrangler deploy` must work from a fresh checkout
// without a code-generation step in front of it, and `tests/manifest.test.ts` is what
// keeps the committed copy honest.

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { createServer } from "../../dist/server.js";
import { PROTOCOL_VERSIONS, readServerSurface } from "./tool-manifest.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, "..", "src", "tool-manifest.generated.ts");

// An empty env, not the process environment: the manifest must describe the tool
// surface, and nothing about it may depend on which keys this machine happens to hold.
const surface = await readServerSurface(createServer({ env: {} }));

const toolsLines = surface.tools.map((tool) => `  ${JSON.stringify(tool)},`).join("\n");

const banner = `// SPDX-License-Identifier: Apache-2.0
// GENERATED FILE — do not edit by hand. Regenerate with:
//   pnpm -r --include-workspace-root build && pnpm --filter @flop-labs/tclk-mcp run gen:worker-manifest

export interface ManifestTool {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  [key: string]: unknown;
}

export const PROTOCOL_VERSIONS: readonly string[] = ${JSON.stringify(PROTOCOL_VERSIONS.supported)};
export const LATEST_PROTOCOL_VERSION = ${JSON.stringify(PROTOCOL_VERSIONS.latest)};
export const SERVER_INFO = ${JSON.stringify(surface.serverInfo)} as const;
export const INSTRUCTIONS = ${JSON.stringify(surface.instructions)};
export const TOOLS: readonly ManifestTool[] = [
${toolsLines}
];
`;

mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, banner);
process.stdout.write(`wrote ${out} (${surface.tools.length} tools)\n`);
