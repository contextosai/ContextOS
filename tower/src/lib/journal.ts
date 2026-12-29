/** Tower's own journal, from `GET /api/journal`. */
export interface JournalPage {
  /** Oldest first. */
  entries: { sequence: number; kind: string; emitted_at: string; payload: Record<string, unknown>; record_hash: string }[];
  /** The newest entry's number. */
  head: number;
  /** Entries up to this one are archived and gone from the store. */
  trimmed_through: number;
}

export interface Older {
  from: number;
  limit: number;
}

const PAGE = 200;

/** The entries before `page`, or undefined when Tower's store holds none. */
export function olderPage(page: JournalPage): Older | undefined {
  const first = page.entries[0]?.sequence ?? 0;
  const from = Math.max(first - PAGE, page.trimmed_through + 1);
  return first > from ? { from, limit: first - from } : undefined;
}

export function pagePath(older: Older | null): string {
  return older ? `/api/journal?from=${older.from}&limit=${older.limit}` : `/api/journal?limit=${PAGE}`;
}
