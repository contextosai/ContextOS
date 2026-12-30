/** What `POST /api/cases/{id}/investigate` reports: an AI draft, checked by Tower. */
export interface Evidence {
  kind: string;
  id: string;
  /** Tower has this item and the model was shown it. */
  exists: boolean;
}

export interface Point {
  what: string;
  evidence: Evidence[];
  supported: boolean;
}

export interface SwitchOff {
  kind: "agent" | "capability";
  target: string;
  why: string;
  exists: boolean;
  impact: { agents: number; agents_using_it: number; named: string[]; already_off_on: string[]; limited: boolean } | null;
}

export interface Investigation {
  summary: string;
  timeline: (Point & { at: string })[];
  causes: { cause: string; likelihood: string; supported: boolean; for: Point[]; against: Point[] }[];
  unknown: string[];
  containment: SwitchOff[];
  next_checks: string[];
}

export interface Investigated {
  investigation: Investigation;
  steps: { tool: string }[];
  unverified_sources: string[];
  model: string;
}

/** What switching `s` off stops, as Tower counts it. */
export function stops(s: SwitchOff): string {
  if (!s.impact) return "Not in the inventory: Tower cannot say what this stops.";
  const { agents, agents_using_it: using, already_off_on: off, limited } = s.impact;
  const who = `${agents} ${agents === 1 ? "agent" : "agents"}${limited ? " in your sources, perhaps more in others" : ""}`;
  const used = s.kind === "capability" ? `; ${using} used it` : "";
  return `Stops ${who}${used}.${off.length ? ` Already off on ${off.join(", ")}.` : ""}`;
}

/** Tower's limit for a note. */
const NOTE = 8192;

/** The report as a note for the case's timeline, with what Tower could not confirm marked. */
export function asNote(out: Investigated): string {
  const i = out.investigation;
  const cites = (p: Point) => p.evidence.filter((e) => e.exists).map((e) => `${e.kind}:${e.id}`);
  const point = (sign: string, p: Point) => `  ${sign} ${p.what} (${cites(p).join(", ") || "no evidence Tower could confirm"})`;
  const lines = [
    `AI draft (${out.model}), added by a person.`,
    i.summary,
    ...i.causes.flatMap((c) => [`Cause, ${c.likelihood}${c.supported ? "" : ", without evidence"}: ${c.cause}`, ...c.for.map((p) => point("+", p)), ...c.against.map((p) => point("-", p))]),
    ...i.unknown.map((u) => `Not known: ${u}`),
    ...i.next_checks.map((n) => `To check: ${n}`),
  ];
  const text = lines.join("\n");
  // The limit is in bytes.
  const bytes = new TextEncoder().encode(text);
  if (bytes.length <= NOTE) return text;
  return new TextDecoder().decode(bytes.slice(0, NOTE - 8)).replace(/\uFFFD+$/, "") + "\n…";
}
