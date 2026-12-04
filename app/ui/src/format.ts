export const DAY = 86400;
export const nowSecs = () => Math.floor(Date.now() / 1000);

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

export function ago(ts: number) {
  const s = Math.max(0, nowSecs() - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < DAY) return `${Math.floor(s / 3600)}h ago`;
  if (s < 2 * DAY) return "yesterday";
  return `${Math.floor(s / DAY)} days ago`;
}

/** "45m", "20h", "3d": minutes rounded up, so what is left never reads as none. */
function span(secs: number) {
  if (secs < 3600) return `${Math.ceil(secs / 60)}m`;
  if (secs < DAY) return `${Math.round(secs / 3600)}h`;
  return `${Math.round(secs / DAY)}d`;
}

export function until(ts: number | null | undefined) {
  if (ts == null) return "never expires";
  const s = ts - nowSecs();
  return s <= 0 ? "expired" : `expires in ${span(s)}`;
}

export function timeLeft(ts: number | null) {
  if (ts == null) return "No expiry";
  const s = ts - nowSecs();
  return s <= 0 ? "Ended" : `${span(s)} left`;
}

export function relDays(ts: number) {
  const days = Math.round((ts - daysFromToday(0)) / DAY);
  if (days < 0) return `${-days} days ago`;
  if (days === 0) return "today";
  return days === 1 ? "tomorrow" : `in ${days} days`;
}

export function mmss(secs: number) {
  return `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;
}

/** Expiry dates are UTC midnight, so they are shown in UTC. */
export function utcDate(ts: number) {
  const d = new Date(ts * 1000);
  return `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}, ${d.getUTCFullYear()}`;
}

export function isoDate(ts: number | null | undefined) {
  return ts == null ? "" : new Date(ts * 1000).toISOString().slice(0, 10);
}

export function parseIsoDate(v: string) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v.trim());
  if (!m) return null;
  const [y, mo, d] = m.slice(1).map(Number);
  const t = Date.UTC(y, mo - 1, d);
  const back = new Date(t);
  if (back.getUTCFullYear() !== y || back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d) {
    return null;
  }
  return t / 1000;
}

export function daysFromToday(days: number) {
  const now = new Date();
  return Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + days) / 1000;
}

interface Expiry {
  text: string;
  status: "" | "good" | "warning" | "critical";
  left: string;
}

export function expiry(ts: number | null | undefined): Expiry {
  if (ts == null) return { text: "No expiry", status: "", left: "" };
  const days = Math.ceil((ts - nowSecs()) / DAY);
  if (days <= 0) return { text: "Expired", status: "critical", left: utcDate(ts) };
  if (days <= 14) {
    return {
      text: days === 1 ? "1 day left" : `${days} days left`,
      status: "warning",
      left: utcDate(ts),
    };
  }
  return { text: utcDate(ts), status: "good", left: `in ${days} days` };
}

export function clock(ts: number) {
  const d = new Date(ts * 1000);
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

export function dayLabel(ts: number) {
  const d = new Date(ts * 1000);
  const today = new Date();
  const start = (x: Date) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((start(today) - start(d)) / (DAY * 1000));
  if (diff === 0) return "Today";
  if (diff === 1) return "Yesterday";
  const label = `${MONTHS[d.getMonth()]} ${d.getDate()}`;
  return d.getFullYear() === today.getFullYear() ? label : `${label}, ${d.getFullYear()}`;
}

export function localDay(ts: number) {
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

export function plural(n: number, word: string) {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

/** "api.example.com" from a URL, whatever its scheme. */
export function hostOf(url: string) {
  return url.replace(/^[a-z]+:\/\//i, "").split(/[/?#]/)[0] || url;
}

export function shownFolder(folder: string, home: string | null | undefined) {
  if (!home || home === "/") return folder;
  const h = home.endsWith("/") ? home.slice(0, -1) : home;
  return folder === h || folder.startsWith(`${h}/`) ? `~${folder.slice(h.length)}` : folder;
}

export function duration(secs: number) {
  return secs % 3600 === 0 ? plural(secs / 3600, "hour") : plural(Math.round(secs / 60), "minute");
}
