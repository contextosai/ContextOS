export function ago(iso: string | number | undefined, now = Date.now()): string {
  if (iso === undefined) return "—";
  const t = typeof iso === "number" ? iso : Date.parse(iso);
  if (Number.isNaN(t)) return String(iso);
  const s = Math.round((now - t) / 1000);
  if (s < 0) return "just now";
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function time(iso: string | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
}

/** A time in seconds since 1970, as a laptop or a bundle states it. One that no calendar
 *  has stays a number: making a date of it throws, and takes the whole page with it. */
export function unixTime(seconds: number | undefined | null): string {
  if (seconds === undefined || seconds === null) return "—";
  const d = new Date(seconds * 1000);
  return Number.isNaN(d.getTime()) ? String(seconds) : time(d.toISOString());
}

export function clock(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString(undefined, { hour12: false }) + `.${String(d.getMilliseconds()).padStart(3, "0")}`;
}

export function duration(fromIso: string, toIso: string): string {
  const ms = Date.parse(toIso) - Date.parse(fromIso);
  if (Number.isNaN(ms)) return "—";
  if (ms < 1000) return `${ms} ms`;
  // Rounded before it is split, or a minute would have sixty seconds.
  const tenths = Math.round(ms / 100);
  if (tenths < 600) return `${(tenths / 10).toFixed(1)} s`;
  const s = Math.round(ms / 1000);
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${(ms / 3_600_000).toFixed(1)} h`;
}

export const n = (v: number | undefined | null, digits = 0) =>
  v === undefined || v === null || Number.isNaN(v) ? "—" : v.toLocaleString(undefined, { maximumFractionDigits: digits });

/** `sha256:abcdef…1234` */
export function short(digest: string | undefined, keep = 10): string {
  if (!digest) return "—";
  const body = digest.startsWith("sha256:") ? digest.slice(7) : digest;
  return body.length <= keep + 4 ? digest : `${digest.startsWith("sha256:") ? "sha256:" : ""}${body.slice(0, keep)}…${body.slice(-4)}`;
}

export const pct = (v: number | undefined) => (v === undefined ? "—" : `${Math.round(v * 100)}%`);

/** A calendar day such as `2026-12-28`, as Tower counts it (UTC). */
export function day(date: string): string {
  const d = new Date(`${date}T00:00:00Z`);
  return Number.isNaN(d.getTime()) ? date : d.toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" });
}
