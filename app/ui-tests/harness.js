import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const HERE = fileURLToPath(new URL(".", import.meta.url));
// The built UI (`bun run build:ui`), as Tauri embeds it.
const UI = join(HERE, "..", "dist");
const MOCK = await readFile(join(HERE, "mock.js"), "utf8");
const CSP = JSON.parse(await readFile(join(HERE, "..", "src-tauri", "tauri.conf.json"), "utf8")).app
  .security.csp;
const TYPES = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".css": "text/css",
  ".woff2": "font/woff2",
};

/** Serves the built UI with the app's CSP, so an inline style or script fails here too. */
export function serve() {
  const server = createServer(async (req, res) => {
    const path = normalize(decodeURIComponent(new URL(req.url, "http://x").pathname));
    const file = join(UI, path === "/" ? "index.html" : path);
    if (!file.startsWith(UI)) return res.writeHead(403).end();
    try {
      const body = await readFile(file);
      res.writeHead(200, {
        "content-type": TYPES[extname(file)] || "application/octet-stream",
        "content-security-policy": CSP,
      });
      res.end(body);
    } catch {
      res.writeHead(404).end();
    }
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

export async function launch() {
  return chromium.launch();
}

/** A page on the mock backend; `page.errors` collects console errors and CSP violations. */
export async function open(
  browser,
  server,
  { width = Number(process.env.UI_WIDTH) || 1280, height = 820, theme = "light", init = "" } = {},
) {
  // Dates and times on screen are compared with fixed strings: one zone and locale everywhere.
  const ctx = await browser.newContext({
    viewport: { width, height },
    colorScheme: theme,
    timezoneId: "UTC",
    locale: "en-US",
  });
  // Under bun's 5 s per test, so a missing element fails its own test, not the browser.
  ctx.setDefaultTimeout(3000);
  const page = await ctx.newPage();
  page.errors = [];
  page.on("pageerror", (e) => page.errors.push(`pageerror: ${e.message}`));
  page.on("console", (m) => {
    if (m.type() === "error" || m.type() === "warning")
      page.errors.push(`${m.type()}: ${m.text()}`);
  });
  await page.addInitScript(`${MOCK}\n${init}`);
  await page.goto(`http://127.0.0.1:${server.address().port}/`);
  await page.waitForSelector("html[data-ready]", { state: "attached" });
  await page.evaluate(() => (window.__calls.length = 0));
  return page;
}
