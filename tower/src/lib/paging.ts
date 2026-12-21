// Tower's list routes answer a page at a time: `?limit=` and the opaque `?cursor=` of
// the previous page's `next_cursor`. Views that sort and filter in the browser read
// every page; the bound keeps a runaway list from holding the tab.

import { api } from "./api";

/** Pages read at most for one list. */
export const MAX_PAGES = 100;

export type Paged = { next_cursor?: string | null };

/** The first page with `field` holding the rows of every page, in order. */
export async function collectPages<T extends object>(
  fetchPage: (cursor: string | null) => Promise<T & Paged>,
  field: keyof T,
  maxPages = MAX_PAGES,
): Promise<T & Paged> {
  const first = await fetchPage(null);
  const rows = [...((first[field] as unknown[] | undefined) ?? [])];
  let cursor = first.next_cursor ?? null;
  for (let pages = 1; cursor && pages < maxPages; pages++) {
    const next = await fetchPage(cursor);
    rows.push(...((next[field] as unknown[] | undefined) ?? []));
    cursor = next.next_cursor ?? null;
  }
  return { ...first, [field]: rows, next_cursor: cursor } as T & Paged;
}

/** `path` with `cursor` added to its query. */
export function withCursor(path: string, cursor: string | null): string {
  if (!cursor) return path;
  return `${path}${path.includes("?") ? "&" : "?"}cursor=${encodeURIComponent(cursor)}`;
}

/** Every page of a list route, merged under `field`. */
export function apiAll<T extends object>(path: string, field: keyof T): Promise<T & Paged> {
  return collectPages<T>((cursor) => api<T & Paged>(withCursor(path, cursor)), field);
}
