// Builds the app's web UI into app/dist, which Tauri embeds (frontendDist).
// Only the TypeScript is bundled; HTML, CSS and fonts are copied as they are,
// because bun's CSS bundling inlines the font as a data: URL (the CSP blocks
// it) and can rewrite media queries into a form WebKit on macOS 12 can't read.
import { cp, mkdir, rm } from "node:fs/promises";

const ui = new URL("../app/ui/", import.meta.url).pathname;
const out = new URL("../app/dist/", import.meta.url).pathname;

await rm(out, { recursive: true, force: true });
await mkdir(out, { recursive: true });

const result = await Bun.build({
  entrypoints: [`${ui}src/main.ts`],
  outdir: `${out}js`,
  target: "browser",
  format: "esm",
  naming: "main.js",
});
if (!result.success) {
  for (const log of result.logs) console.error(log);
  process.exit(1);
}

for (const file of ["index.html", "app.css"]) await cp(ui + file, out + file);
await cp(`${ui}style`, `${out}style`, { recursive: true, filter: (path) => !path.endsWith(".js") });
console.log(`built ${out}`);
