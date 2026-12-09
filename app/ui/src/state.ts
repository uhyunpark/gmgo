import { call } from "./api";
import { DAY, nowSecs } from "./format";
import type {
  AgentsInfo,
  DeletedView,
  Boot,
  LastUsed,
  ProjectView,
  Queued,
  Requester,
  SecretInfo,
  SecretMeta,
  SettingsView,
  StatusInfo,
  TokenRecord,
  UpdateStatus,
} from "./types";

export type View = "secrets" | "alerts" | "agents" | "activity" | "trash" | "settings";

export interface Filter {
  kind: "all" | "api" | "password";
  account: string | null;
  project?: string | null;
}

export type Expiring = SecretMeta & { expires_at: number };

interface State {
  boot: Boot | null;
  secrets: SecretMeta[];
  projects: ProjectView[];
  lastUsed: LastUsed;
  tokens: TokenRecord[];
  status: StatusInfo | null;
  queued: Queued[];
  /** Recently deleted, newest first. */
  deleted: DeletedView[];
  /** Names that hold the same value, by group. */
  sameValues: string[][];
  agents: AgentsInfo | null;
  view: View;
  filter: Filter;
  /** What the Secrets page's search box holds. */
  query: string;
  selected: string | null;
  /** `allowAll`: when Allow all ends, while it is on. */
  lock: { until: number | null; grants: number; allowAll: number | null };
  clip: { name: string | null; clearsAt: number | null };
  settings: SettingsView | null;
  update: UpdateStatus;
}

export const state: State = {
  boot: null,
  secrets: [],
  projects: [],
  lastUsed: {},
  tokens: [],
  status: null,
  queued: [],
  deleted: [],
  sameValues: [],
  agents: null,
  view: "secrets",
  filter: { kind: "all", account: null },
  query: "",
  selected: null,
  lock: { until: null, grants: 0, allowAll: null },
  clip: { name: null, clearsAt: null },
  settings: null,
  update: { state: "none" },
};

const listeners = new Set<() => void>();

export function onChange(fn: () => void) {
  listeners.add(fn);
}

export function changed() {
  for (const fn of listeners) fn();
}

export async function loadSecrets() {
  const [secrets, lastUsed, projectList] = await Promise.all([
    call<SecretMeta[]>({ op: "list_secrets" }),
    call<LastUsed>({ op: "last_used" }).catch((): LastUsed => ({})),
    call<ProjectView[]>({ op: "list_projects" }).catch((): ProjectView[] => []),
  ]);
  state.secrets = secrets;
  state.lastUsed = lastUsed;
  state.projects = projectList;
  if (state.selected && !secrets.some((s) => s.name === state.selected)) state.selected = null;
}

export async function refreshSecrets() {
  await loadSecrets();
  changed();
}

export async function loadStatus() {
  const st = await call<StatusInfo>({ op: "status" });
  state.status = st;
  state.lock = {
    until: st.unlocked_until,
    grants: st.remembered_approvals,
    allowAll: st.allow_all_until ?? null,
  };
}

export async function loadTokens() {
  state.tokens = await call<TokenRecord[]>({ op: "list_tokens" });
}

export async function loadDeleted() {
  state.deleted = await call<DeletedView[]>({ op: "list_deleted" });
}

export async function loadSameValues() {
  state.sameValues = await call<string[][]>({ op: "list_same_values" });
}

export async function loadQueued() {
  state.queued = (await call<Queued[]>({ op: "list_queued" })).filter((q) => q.state === "waiting");
}

export function secret(name: string) {
  return state.secrets.find((s) => s.name === name) || null;
}

/** validate_name in gmgo-core: a secret's name is a URL path segment. */
export const NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const NAME_RULE = "Lower-case letters, digits, - and _ only";

export function typeLabel(s: SecretMeta) {
  return s.kind.type === "api" ? "API key" : "Password";
}

export function needsAttention(s: SecretMeta): s is Expiring {
  return s.expires_at != null && s.expires_at - nowSecs() <= 14 * DAY;
}

export function accounts() {
  const seen = new Map<string, number>();
  for (const s of [...state.secrets].sort((a, b) => a.created_at - b.created_at)) {
    if (s.account && !seen.has(s.account)) seen.set(s.account, (seen.size % 5) + 1);
  }
  return seen;
}

export function project(name: string) {
  return state.projects.find((p) => p.name.toLowerCase() === name.toLowerCase()) ?? null;
}

export function inProject(s: SecretMeta, name: string) {
  return (s.projects || []).some((p) => p.toLowerCase() === name.toLowerCase());
}

export function accountColor(name: string) {
  return accounts().get(name) || 1;
}

export function matches(s: SecretMeta, q: string) {
  if (!q) return true;
  return [
    s.name,
    s.note,
    s.account,
    typeLabel(s),
    ...(s.tags || []).map((t) => `#${t}`),
    ...(s.projects || []),
  ]
    .filter((f): f is string => Boolean(f))
    .some((f) => f.toLowerCase().includes(q));
}

export function ofKind(list: SecretMeta[], kind: Filter["kind"]) {
  return kind === "all"
    ? list.length
    : list.filter((s) => (s.kind.type === "api") === (kind === "api")).length;
}

function inFilter(s: SecretMeta) {
  const f = state.filter;
  if (f.account != null && s.account !== f.account) return false;
  if (f.project && !inProject(s, f.project)) return false;
  if (f.kind === "api") return s.kind.type === "api";
  if (f.kind === "password") return s.kind.type !== "api";
  return true;
}

export function visibleSecrets() {
  const q = state.query.trim().toLowerCase();
  return state.secrets
    .filter((s) => inFilter(s) && matches(s, q))
    .sort((a, b) => a.name.localeCompare(b.name));
}

/**
 * Search over every secret. An exact name match comes first, so typing "openai"
 * and Enter copies openai, never a longer name that contains it ("0-openai").
 * With no query: the most recently used first.
 */
export function searchSecrets(query: string) {
  const q = query.trim().toLowerCase();
  if (!q) {
    const at = (s: SecretMeta) => state.lastUsed[s.name]?.at ?? 0;
    return [...state.secrets].sort((a, b) => at(b) - at(a) || a.name.localeCompare(b.name));
  }
  const rank = (s: SecretMeta) => {
    const n = s.name.toLowerCase();
    if (n === q) return 0;
    if (n.startsWith(q)) return 1;
    return n.includes(q) ? 2 : 3;
  };
  return state.secrets
    .filter((s) => matches(s, q))
    .sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
}

// AgentInfo::program() in crates/gmgo-daemon/src/approval.rs, word for word: the app must
// name an agent as the daemon does, since remembered approvals cover every process by that name.
const INTERPRETERS = new Set([
  "node",
  "nodejs",
  "python",
  "pypy",
  "bun",
  "deno",
  "ruby",
  "perl",
  "php",
]);
const RUNNERS = new Set([
  "npx",
  "pnpx",
  "bunx",
  "uvx",
  "pipx",
  "uv",
  "npm",
  "pnpm",
  "yarn",
  "poetry",
  "pdm",
  "rye",
  "hatch",
  "conda",
  "mamba",
  "micromamba",
  "pixi",
  "corepack",
  "nix",
]);
const VALUE_FLAGS = new Set([
  "-W",
  "-X",
  "-r",
  "--require",
  "--import",
  "--loader",
  "--experimental-loader",
  "--env-file",
  "--input-type",
  "-C",
  "--conditions",
  "--title",
  "--inspect-port",
  "-I",
  "-E",
  "--check-hash-based-pycs",
]);
const GENERIC = new Set([
  "cli.js",
  "cli.mjs",
  "cli.cjs",
  "cli.ts",
  "index.js",
  "index.mjs",
  "index.ts",
  "main.js",
  "main.ts",
  "main.py",
  "__main__.py",
  "cli.py",
  "app.py",
  "run.py",
]);
const CODE_FLAGS = new Set(["-c", "-e", "--eval", "-p", "--print"]);

const baseName = (w: string) => w.split("/").pop() ?? w;
const isInterpreter = (w: string) => INTERPRETERS.has(w.toLowerCase().replace(/[\d.]+$/, ""));

function programName(command: string): string | null {
  const words = command.split(/\s+/).filter(Boolean);
  if (!words.length) return null;
  let name = baseName(words[0]);
  if (isInterpreter(name)) {
    let i = 1;
    for (;;) {
      const w = words[i++];
      if (w === undefined || CODE_FLAGS.has(w) || VALUE_FLAGS.has(w)) return null;
      if (w === "-m") {
        const module = words[i];
        if (module === undefined) return null;
        name = module;
        break;
      }
      if (w.startsWith("-")) continue;
      // A subcommand (`bun run`, `deno task`), not a script.
      if (!/[/.]/.test(w)) return null;
      name = baseName(w);
      break;
    }
  }
  const ok =
    name !== "" &&
    !name.startsWith("-") &&
    !isInterpreter(name) &&
    !RUNNERS.has(name) &&
    !GENERIC.has(name);
  return ok ? name.slice(0, 40) : null;
}

/** AgentInfo::name(): the program, or else the first word of the command line. */
function agentName(command: string) {
  const first = command.split(/\s+/).find(Boolean) ?? "";
  return programName(command) ?? (baseName(first).slice(0, 40) || "unknown");
}

/**
 * The agent behind a request, e.g. "claude". An agent's request comes from
 * `gmgo run` or `gmgo mcp`, so the daemon names the process above those;
 * the requesting command itself is the fallback.
 */
export function requesterName(req: Requester, fallback: string) {
  if (req.type !== "process") return fallback;
  if (req.agent?.name) return req.agent.name;
  const command = req.agent?.command || req.command;
  return command ? agentName(command) : fallback;
}

/**
 * A readable name for an audit actor, by the daemon's rule for agent names:
 * "node /usr/local/bin/claude … (pid 4242), started by zsh" → "claude".
 * Token labels (proxy calls) stay as they are; the app is "you".
 */
export function shortActor(actor: string | null | undefined) {
  if (actor === "gmgo app") return "you";
  if (!actor) return "unknown";
  if (!/ \(pid \d+\)/.test(actor) && !actor.startsWith("/")) return actor.slice(0, 40);
  return agentName(actor.replace(/ \(pid \d+\)[\s\S]*$/, ""));
}

export function addedBy(meta: SecretInfo | null | undefined, key: string) {
  const src = meta?.sources?.[key];
  if (!src) return null;
  const d = new Date(src.at * 1000);
  return `Added by ${src.by} on ${d.toLocaleDateString(undefined, { month: "short", day: "numeric" })}`;
}
