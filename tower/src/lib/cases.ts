/** Incident cases, from `GET /api/cases`. */
export const STATUSES = ["open", "investigating", "contained", "resolved", "closed"] as const;
export type CaseStatus = (typeof STATUSES)[number];

/** Someone still has to act on these. */
export const ACTIVE: readonly CaseStatus[] = ["open", "investigating", "contained"];

/** Tower lists the newest this many cases of a status. */
export const LISTED = 200;

export interface CaseRow {
  id: string;
  title: string;
  severity: string;
  status: string;
  owner: string;
  opened_at: string;
  summary: string;
  links: { kind: string; ref: string; source?: string }[];
  timeline?: { at: string; by: string; kind: string; text: string }[];
}

const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

/** The most severe first, and the newest first among equals. */
export function worstFirst(cases: CaseRow[]): CaseRow[] {
  const rank = (c: CaseRow) => RANK[c.severity] ?? 4;
  return [...cases].sort((a, b) => rank(a) - rank(b) || b.opened_at.localeCompare(a.opened_at));
}

/** How many cases a tab holds: a dash until Tower has listed them all, a plus when a list is full. */
export function howMany(lists: (CaseRow[] | undefined)[]): string {
  if (lists.some((l) => l === undefined)) return "—";
  const total = lists.reduce((sum, l) => sum + l!.length, 0);
  return total.toLocaleString() + (lists.some((l) => l!.length >= LISTED) ? "+" : "");
}
