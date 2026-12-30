import { chmodSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = join(__dirname, "..");
const distDir = join(rootDir, "dist");

mkdirSync(distDir, { recursive: true });

await build({
  entryPoints: [join(rootDir, "src", "index.ts")],
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  external: ["nanocurrency-web"],
  outfile: join(distDir, "index.js"),
});

const cliOut = join(distDir, "cli.js");
await build({
  entryPoints: [join(rootDir, "src", "cli.ts")],
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  external: ["nanocurrency-web"],
  banner: { js: "#!/usr/bin/env node" },
  outfile: cliOut,
});

try {
  chmodSync(cliOut, 0o755);
} catch {
  // Windows ignores chmod
}

console.log("Built @nano402/mcp-gateway successfully.");
