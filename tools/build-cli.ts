// Builds the gmgo CLI and puts it where Tauri looks for the app's sidecar
// (bundle > externalBin): app/src-tauri/binaries/gmgo-cli-<target triple>.
// The app ships it so people without Rust get the command, and so agents
// can be registered with a path inside the app.
//
// Tauri runs this before `tauri dev` and `tauri build` and says what it is
// building in TAURI_ENV_TARGET_TRIPLE and TAURI_ENV_DEBUG. Run by hand (for
// a plain `cargo build` in app/src-tauri) it builds a debug CLI for this
// machine. `--release` and `--target <triple>` override both.
import { copyFile, mkdir } from "node:fs/promises";

const root = new URL("../", import.meta.url).pathname;
const out = `${root}app/src-tauri/binaries/`;

const args = process.argv.slice(2);
const flag = (name: string) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};

async function run(cmd: string[]) {
  const p = Bun.spawn(cmd, { cwd: root, stdout: "inherit", stderr: "inherit" });
  if ((await p.exited) !== 0) throw new Error(`failed: ${cmd.join(" ")}`);
}

async function hostTriple() {
  const p = Bun.spawn(["rustc", "-vV"], { stdout: "pipe" });
  const text = await new Response(p.stdout).text();
  const host = text.match(/^host: (\S+)$/m)?.[1];
  if (!host) throw new Error("rustc -vV printed no host triple");
  return host;
}

const target = flag("--target") ?? process.env.TAURI_ENV_TARGET_TRIPLE ?? (await hostTriple());
const release =
  args.includes("--release") ||
  (!!process.env.TAURI_ENV_TARGET_TRIPLE && process.env.TAURI_ENV_DEBUG !== "true");
const profile = release ? "release" : "debug";

/** Builds for one real triple and copies the result next to the app's sources. */
async function build(triple: string) {
  const host = await hostTriple();
  const cmd = ["cargo", "build", "-p", "gmgo-cli", "--locked"];
  if (release) cmd.push("--release");
  // Without --target cargo reuses target/<profile>, which the tests and a
  // plain `cargo build` share, instead of building everything a second time.
  if (triple !== host) cmd.push("--target", triple);
  await run(cmd);
  const built =
    triple === host ? `${root}target/${profile}/gmgo` : `${root}target/${triple}/${profile}/gmgo`;
  const dest = `${out}gmgo-cli-${triple}`;
  await copyFile(built, dest);
  return dest;
}

await mkdir(out, { recursive: true });
if (target === "universal-apple-darwin") {
  // Tauri builds each architecture on its own, then joins them: each build
  // looks for its own sidecar, and the bundle for the joined one.
  const arm = await build("aarch64-apple-darwin");
  const intel = await build("x86_64-apple-darwin");
  await run(["lipo", "-create", "-output", `${out}gmgo-cli-universal-apple-darwin`, arm, intel]);
} else {
  await build(target);
}
console.log(`built gmgo-cli (${profile}) for ${target}`);
