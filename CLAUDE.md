# gmgo

- `crates/`: the Rust workspace (core, platform, daemon, CLI).
- `app/src-tauri/`: the Tauri app. It is its own Cargo workspace.
- `app/ui/`: the app's web UI: TypeScript in `app/ui/src/` (no framework), HTML and CSS.
  `bun run build:ui` (`tools/build-ui.ts`) bundles the TypeScript into `app/dist/`, the folder Tauri
  embeds, and copies HTML, CSS and fonts unchanged.
- The app ships the CLI (`bundle > externalBin`): `bun run build:cli` (`tools/build-cli.ts`) builds
  it into `app/src-tauri/binaries/gmgo-cli-<target triple>`. `bun run app` (`tauri dev`) and `bun
  run app:build` (`tauri build`; the Tauri CLI comes from `bun install`) run both builds first; a
  plain `cargo build` in `app/src-tauri` needs them run by hand, and fails without them.
- `app/ui/style/`: `tokens.css` (colours, spacing, type), `components.css` (buttons, inputs, rows,
  sheets…), `icons.js` (the Lucide icons the app draws) and the font. `app.css` holds the app's
  layout. A reusable pattern goes in `components.css`, a one-off in `app.css`.
- `app/ui-tests/`: Playwright tests of the built UI against a mock daemon (`mock.js`, with shapes
  captured from a real one).
- `docs/`: the user docs (`guide.md`, `cli.md`, `SECURITY.md`, `ARCHITECTURE.md`). When behaviour
  changes, change the doc that describes it.
- `packaging/homebrew/`: the Homebrew cask; it goes in a tap repository.

## What gmgo is

Product decisions. Don't build on a premise that isn't here. When one changes, change this list in
the same commit.

- A vault first. Keeping and finding your own keys is the product, equal to agent access. A secret
  needs a name and a value and nothing else, and its type is only API key or Password.
- The one promise: a secret's value doesn't enter an agent's context. An agent gets a gmgo token
  and the proxy puts the real key in; a password, or a key a command needs itself (an upload),
  goes to one approved command.
- Don't design around a hostile agent or an unlikely threat, and don't give one as the reason for a
  choice. The approval prompt shows what is asked, and the person decides.
- Where a key goes is the agent's to say. Each call names the API's host after the key
  (`/openai/api.openai.com/v1/…`); a token is permission to use the key, not an address. A key has
  no address of its own: gmgo never asks the person for one and never saves one an agent gave.
- gmgo guesses nothing from a name, a variable's or a key's: not a service, an address or which key
  is meant. The person tells the agent which key to use, by its name or its project's, and the agent
  asks when unsure; in the approval prompt the person can give another key of the same type. An
  import calls a value an API key only by its shape (`sk-proj-…`), else a password.
- A folder the person chooses to import from is one project; the folders inside it are part of it.
- `.env` files are the person's. gmgo reads them to import and never changes them; nothing in the
  app or the docs tells anyone to take values out of them, and gmgo doesn't replace them.
- Approvals last (Once, 1 day, Always until Lock), and a prompt nobody answers waits in the queue.
  Asking seldom is a goal.
- Allow all is the person deciding ahead: for 1, 4 or 8 hours every token and command is approved
  (never a reveal, a copy or a change), what it gave ends with it, and the person reads afterwards
  what it let through.
- The person never has to learn a command. Agents learn gmgo from the MCP server's text
  (`crates/gmgo-cli/src/mcp.rs`), so a change in behaviour changes that text too.
- A key is used in projects and belongs to an account, by name, never by a path.

## Working on it

- Report only what you checked, and say what you didn't (Keychain, Touch ID and the menu bar run
  only on a Mac). A screenshot uses data the real code produces. Look at a new control open and
  closed, at both widths, before calling it done.
- Never print, log or commit a secret's value. Tests and screenshots use dummy values and a
  temporary vault, never a real `~/.gmgo`.
- A draft or mockup lives in a scratch folder, never in the repository's sources.

## Before committing

`bun install` once, then `bun run check` before a push: formatting, clippy, Rust tests, types,
Biome and the UI tests at both widths. `bun run format` fixes formatting. The linters and tests
enforce the code style; what they can't check is below.

## Conventions

- Lints live in `[workspace.lints]` in `Cargo.toml`, and the app crate's `[lints]` repeats them:
  keep the two in step.
- Daemon response shapes live in `app/ui/src/types.ts`: keep them in step with the Rust structs
  and `app/ui-tests/mock.js`.
- Name a control for what the person is doing ("Import from project"), not for how it works
  (".env"). A button says the whole action ("Choose folder…"), in sentence case.
- As little copy as a control needs: no help paragraphs, nothing folded away in a form.
- No `color-mix()` or range media queries: the app supports macOS 12, whose WebKit lacks them.
- A comment says why (a security reason, a platform quirk, a race), never what the code says.
  Clap reads `///` as `--help` text.
- Commits: [Conventional Commits](https://www.conventionalcommits.org/) in English,
  `type(scope): summary` (imperative, lower case, 72 characters at most), then a body that says
  what changed and why. One logical change per commit.
