// The endpoint policy lifecycle as Tower reports it: drafts with versions, signed
// releases and where each is published.

export interface DraftVersion {
  version: number;
  text: string;
  policy_digest: string;
  policy_id: string;
  by: string;
  at: string;
  note: string;
  signed_as: string[];
}

export interface Draft {
  name: string;
  latest: DraftVersion | null;
  versions: DraftVersion[];
}

export interface Publication {
  at: string;
  by: string;
  target: "fleet" | string[];
  note: string;
}

export type ReleaseState = "published" | "published_to_devices" | "signed" | "superseded";

export interface Release {
  digest: string;
  state: ReleaseState;
  policy_id: string | null;
  policy_digest: string;
  mode: string | null;
  issuer: string;
  kid: string;
  valid_until: number;
  expired: boolean;
  suspended: boolean;
  uploaded_by: string;
  uploaded_at: string;
  publications: Publication[];
  fleet: boolean;
  devices: number;
  assigned: number;
  acknowledged: number;
}

export const STATE_LABEL: Record<ReleaseState, string> = {
  published: "Fleet policy",
  published_to_devices: "Assigned to devices",
  signed: "Signed, not published",
  superseded: "Superseded",
};

/** "3 of 4 applied", or what is true when nothing is assigned. */
export function acknowledgement(r: Pick<Release, "assigned" | "acknowledged">): string {
  if (r.assigned === 0) return "no device assigned";
  return `${r.acknowledged} of ${r.assigned} applied`;
}

/** Where a publication sent the release, in words. */
export function target(p: Publication): string {
  if (p.target === "fleet") return "the fleet";
  return p.target.length === 1 ? (p.target[0] ?? "") : `${p.target.length} devices`;
}

export interface DiffLine {
  op: " " | "+" | "-";
  text: string;
}

/** A line diff from `before` to `after` (longest common subsequence). */
export function lineDiff(before: string, after: string): DiffLine[] {
  const a = before.split("\n");
  const b = after.split("\n");
  // Keep a whitespace-heavy 64 KiB policy from allocating a quadratic matrix.
  if ((a.length + 1) * (b.length + 1) > 1_000_000) {
    return [{ op: "-", text: before }, { op: "+", text: after }];
  }
  const w = b.length + 1;
  // lcs[i * w + j]: the longest common run of a[i..] and b[j..].
  const lcs = new Array<number>((a.length + 1) * w).fill(0);
  const at = (i: number, j: number) => lcs[i * w + j] ?? 0;
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      lcs[i * w + j] = a[i] === b[j] ? at(i + 1, j + 1) + 1 : Math.max(at(i + 1, j), at(i, j + 1));
    }
  }
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    const x = a[i];
    const y = b[j];
    if (x !== undefined && y !== undefined && x === y) {
      out.push({ op: " ", text: x });
      i++;
      j++;
    } else if (x !== undefined && (y === undefined || at(i + 1, j) >= at(i, j + 1))) {
      out.push({ op: "-", text: x });
      i++;
    } else {
      out.push({ op: "+", text: y ?? "" });
      j++;
    }
  }
  return out;
}

/** Device ids typed into one field, separated by commas, spaces or lines. */
export function deviceList(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).filter(Boolean))];
}

export type EnrollmentState = "open" | "used" | "expired" | "revoked";

export interface Enrollment {
  id: string;
  note: string;
  state: EnrollmentState;
  issued_by: string;
  issued_at: string;
  expires_at: string;
  uses: number;
  uses_left: number;
  enrolled: number;
  revoked_devices: number;
  release: string | null;
  agents: string[] | null;
  revoked: { at: string; by: string; reason: string } | null;
}

export interface Issued {
  id: string;
  token: string;
  expires_at: string;
  uses: number;
  installer: string;
}

/** The agents an installer can hook, as `ctx endpoint install` names them. */
export const INSTALLABLE = ["claude-code", "codex", "cursor"] as const;
