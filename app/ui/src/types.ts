// What the daemon and the Tauri commands send, as serde writes it. A field
// with `skip_serializing_if` may be missing (`?`); an Option without it comes
// as null.

/** Unix seconds. */
export type Secs = number;

export interface ApiKind {
  type: "api";
  upstream: string;
  header: string;
  prefix: string;
  /** Null from the daemon; the app leaves it out. */
  key_env?: string | null;
  base_url_env?: string | null;
}

export type SecretKind = ApiKind | { type: "env" };

export interface Source {
  by: string;
  at: Secs;
}

export interface SecretInfo {
  note?: string;
  account?: string;
  url?: string;
  expires_at?: Secs;
  tags?: string[];
  projects?: string[];
  /** Keyed `created`, `account`, `expires_at`, `tag:<tag>` or `project:<name>`. */
  sources?: Record<string, Source>;
}

export interface SecretMeta extends SecretInfo {
  name: string;
  kind: SecretKind;
  created_at: Secs;
  updated_at: Secs;
}

/** SecretInfo as the app sends it: an empty field is null, and the daemon fills in defaults. */
export interface SecretInfoInput {
  note?: string | null;
  account?: string | null;
  url?: string | null;
  expires_at?: Secs | null;
  tags?: string[];
  projects?: string[];
}

export interface ProjectView {
  name: string;
  folders: string[];
  missing: string[];
  secrets: number;
}

export type Boot = { error: string | null; home?: string | null } & (
  | { running: true; proxy_url: string }
  | { running: false; proxy_url: null }
);

export interface StatusInfo {
  version: string;
  proxy_url: string;
  keystore: string;
  approver: string;
  vault_path: string;
  secrets: number;
  tokens: number;
  last_backup_at: Secs | null;
  unbacked_changes: number;
  unlocked_until: Secs | null;
  remembered_approvals: number;
  expiring_soon: number;
  queued: number;
  allow_all_until: Secs | null;
  allowed_away: number;
}

export interface LastUse {
  at: Secs;
  /** "proxy", "run", "copy" or "reveal". */
  how: string;
  by: string;
}

export type LastUsed = Record<string, LastUse>;

/** A method/path allow-list entry; no methods means any. */
export interface AccessRule {
  secret?: string;
  methods?: string[];
  path: string;
}

export interface TokenRecord {
  id: string;
  label: string;
  hash: string;
  /** Secret names, or `*` for every API secret. */
  scopes: string[];
  created_at: Secs;
  expires_at: Secs | null;
  rules?: AccessRule[];
  ends_on_lock?: boolean;
  /** The agent program it was issued to (`claude`), when gmgo could name one. */
  agent?: string;
  /** The process it ends with: `gmgo run`'s own. */
  ends_with?: { pid: number; started: string };
  /** Keys the person swapped in: the name the agent asked for → the key it gets. */
  aliases?: Record<string, string>;
}

export interface IssueTokenResult {
  token: string;
  record: TokenRecord;
  env: Record<string, string>;
  /** Variables left out of `env` because two keys would set them (a `*` token), and why. */
  env_left_out?: string;
}

/** One request Allow all let through. */
export interface AwayEntry {
  at: Secs;
  actor: string;
  action: string;
  /** The prompt it would have shown ("Give db-prod to `npm run migrate`"). */
  title: string;
  secrets: string[];
}

export interface AwayReport {
  until: Secs | null;
  started_at: Secs | null;
  ended_at: Secs | null;
  allowed: AwayEntry[];
}

/** `lock`. The app answers with an error instead when `not_saved` is set. */
/** A deleted secret, kept 30 days: no value. */
export interface DeletedView {
  id: string;
  name: string;
  kind: SecretKind;
  deleted_at: Secs;
  purge_at: Secs;
}

/** When one of a secret's earlier values was replaced: no value. */
export interface EarlierView {
  id: string;
  replaced_at: Secs;
  purge_at: Secs;
}

export interface EndedAccess {
  tokens: number;
  approvals: number;
}

export interface LockReport {
  forgot: number;
  revoked_tokens: number;
  ended_allow_all?: boolean;
  not_saved?: string;
}

export interface PutSecretResult {
  outcome: "created" | "updated";
}

export interface RevealResult {
  value: string;
}

export interface AuditEntry {
  v?: number;
  seq: number;
  ts: Secs;
  /** e.g. `proxy`, `secret.create`, `token.issue`, `run.inject`, `approval`. */
  action: string;
  /** `allowed`, `denied`, `error`, or an HTTP status for proxied requests. */
  outcome: string;
  actor?: string;
  secret?: string;
  token?: string;
  detail?: string;
  prev: string;
  hash: string;
}

export interface VerifyReport {
  entries: number;
  ok: boolean;
  unkeyed: number;
  broken_at: number | null;
  reason: string | null;
}

/** A coding agent found on this Mac (`agents_scan`; `AgentStatus` in gmgo-platform). */
export interface LocalAgent {
  id: string;
  name: string;
  connected: boolean;
  outdated: boolean;
  problem: string | null;
}

export interface AgentsInfo {
  /** The gmgo command agents run; null when it isn't installed. */
  gmgo: string | null;
  agents: LocalAgent[];
  /** The entry to add to an agent gmgo doesn't know, as JSON and in words. */
  manual: string | null;
  manual_words: string | null;
  /** Why agents can't be connected yet, and a command that fixes it. */
  problem: string | null;
  fix: string | null;
}

export interface AgentInfo {
  pid: number;
  started: string;
  command: string;
  /** AgentInfo::name() in the daemon, which can read the file system to find a path cut at a space. */
  name?: string;
}

export type Requester =
  | {
      type: "process";
      pid: number | null;
      command: string | null;
      parent: string | null;
      agent: AgentInfo | null;
    }
  | { type: "gui" }
  | { type: "internal" };

export interface RememberChoice {
  /** 0 is "Always": until Lock. */
  secs: number;
  label: string;
}

/**
 * Who a remembered approval would cover. A proxy token or a run from a named program: every
 * session of it ("claude"), for 1 day or Always. A reveal, or a program with no name: one
 * process ("claude (pid 4242)"), for 1 hour.
 */
export interface RememberOffer {
  agent: string;
  every_session: boolean;
  choices: RememberChoice[];
}

export interface ApprovalRequest {
  id: string;
  /** e.g. `reveal`, `issue_token`, `run`, `create_secret_from_saved`. */
  action: string;
  title: string;
  details: string[];
  requester: Requester;
  created_at: Secs;
  /** Null when the request can only be approved once (a token for every key, a delete). */
  remember: RememberOffer | null;
  /** How gmgo chose a secret the requester didn't name; shown under the title. */
  picked?: string | null;
  /** Keys the person may give in place of those asked for; never on a queued request. */
  swappable?: SwapOffer[];
}

export interface SwapOffer {
  asked: string;
  choices: string[];
}

export interface Grant {
  id: string;
  action: string;
  secrets: string[];
  /** The one process it covers; absent when it covers every session of `program`. */
  agent?: AgentInfo;
  agent_label: string;
  program?: string;
  created_at: Secs;
  /** null: until Lock ("Always"). */
  expires_at: Secs | null;
  rules?: AccessRule[];
  /** Only on a token approval an older vault kept, from when keys had an address: shown as is. */
  address?: string;
  /** Keys the person swapped in: the name asked for → the key given. */
  swap?: Record<string, string>;
}

export type QueueState =
  | { state: "waiting" }
  | { state: "approved"; remember_secs: number | null }
  | { state: "denied" };

export type Queued = {
  request: ApprovalRequest;
  queued_at: Secs;
  expires_at: Secs;
} & QueueState;

/** `resolve_approval`: serde's adjacently tagged Decision. */
export type Decision =
  | { decision: "approved" }
  | { decision: "approved_for"; reason: number }
  | { decision: "denied"; reason: string }
  | { decision: "no_answer" }
  | { decision: "swapped"; reason: { secs: number | null; swap: Record<string, string> } };

/** `clipboard_status` and the `gmgo://clipboard` event. */
export interface ClipboardInfo {
  name: string | null;
  clears_at: Secs | null;
}

/** `export_backup`; null when the save dialog was cancelled. */
export interface ExportSummary {
  path: string;
  secrets: number;
}

/** `pick_backup`; null when the open dialog was cancelled. */
export interface BackupInfo {
  path: string;
  secrets: number;
  created_at: Secs;
}

export interface ImportReport {
  added: string[];
  updated: string[];
  skipped: string[];
}

export type ErrorCode = "denied" | "pending" | "not_found" | "invalid" | "internal";

export type DaemonResponse<T> =
  | { status: "ok"; result: T }
  | { status: "error"; code: ErrorCode; message: string };

/** The daemon requests the app sends (`Request` in proto.rs). */
export type DaemonRequest =
  | {
      op:
        | "status"
        | "list_secrets"
        | "list_projects"
        | "list_tokens"
        | "list_approvals"
        | "list_queued"
        | "last_used"
        | "lock"
        | "audit_verify"
        | "end_allow_all"
        | "away_report"
        | "dismiss_away_report"
        | "list_deleted"
        | "list_same_values";
    }
  | { op: "restore_deleted" | "purge_deleted"; id: string }
  | { op: "list_earlier_values"; name: string }
  | { op: "reveal_earlier_value" | "restore_earlier_value"; name: string; id: string }
  | { op: "allow_all"; secs: number }
  | { op: "put_secret"; name: string; kind: SecretKind; value: string; info?: SecretInfoInput }
  | { op: "update_secret_info"; name: string; info: SecretInfoInput }
  | { op: "remove_secret"; name: string }
  | { op: "reveal"; name: string; copy?: boolean }
  | {
      op: "issue_token";
      label: string;
      scopes: string[];
      ttl_secs?: number | null;
      rules?: AccessRule[];
    }
  | { op: "revoke_token" | "revoke_approval"; id: string }
  | { op: "end_agent_access"; agent: string }
  | { op: "resolve_queued"; id: string; approve: boolean; remember_secs?: number | null }
  | { op: "audit_tail"; limit?: number; secret?: string };

export interface TauriEvent<T> {
  payload: T;
}

declare global {
  interface Window {
    __TAURI__: {
      core: { invoke(cmd: string, args?: Record<string, unknown>): Promise<unknown> };
      event: {
        listen(event: string, handler: (ev: TauriEvent<unknown>) => void): Promise<() => void>;
      };
    };
  }
}

/** get_settings and the other settings commands (app/src-tauri/src/settings.rs). */
export interface SettingsView {
  touch_id_secs: number;
  clear_clipboard_secs: number;
  end_sessions_on_screen_lock: boolean;
  /** Look for a newer gmgo once a day. */
  check_updates: boolean;
  /** The search shortcut in effect, as the app's accelerator ("CmdOrCtrl+Alt+G"). */
  shortcut: string;
  open_at_login: boolean;
  version: string;
  /** The data folder, with the home folder as "~". */
  data_dir: string;
}

/** A newer gmgo: found, being installed (`percent` once the size is known), or installed and
 * waiting for the restart. The app's `UpdateStatus` (update.rs). */
export type UpdateStatus =
  | { state: "none" }
  | { state: "available"; version: string }
  | { state: "installing"; version: string; percent: number | null }
  | { state: "ready"; version: string };

export interface ImportUse {
  folder: string;
  var: string;
  file: string;
  environment?: string | null;
  /** Set up for the folder on import (`gmgo use`). */
  bind: boolean;
  /** The project folder it is in; none for home and what is outside it. */
  root?: string | null;
  note?: string;
}

export interface ImportProject {
  root: string;
  name: string;
}

/** A value found in .env files; never the value itself. */
export interface ImportCandidate {
  id: number;
  name: string;
  kind: "api" | "env";
  preview: string;
  uses: ImportUse[];
  existing?: string | null;
  suggested: boolean;
}

export interface ImportPlanView {
  candidates: ImportCandidate[];
  projects: ImportProject[];
  files: number;
  skipped_lines: number;
  /** Values left out: importing them again would change nothing. */
  already: number;
}

export interface ImportDone {
  created: string[];
  reused: string[];
  projects: string[];
  notes: string[];
}

/** The app's answer to New project's folder picker: the folder stays in the app until Add. */
export type NewProjectFolder =
  | { kind: "existing"; name: string }
  | { kind: "new"; pick: number; folder: string; name: string };
