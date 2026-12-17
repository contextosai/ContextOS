/** Lossless subset of JsonLogic for the visual editor. An unsupported rule
 * stays in source mode, including an unsupported part of a compound rule. */
export type Fact = { key: string; label: string; kind: "boolean" | "present" | "choice" | "number" | "text"; options: string[] };
export type Condition = { fact: Fact; op: string; value: string };
export type Group = { join: "and" | "or"; rows: Condition[] };

const comparisons: Record<string, string> = {
  "==": "is",
  "!=": "is not",
  ">": "is above",
  ">=": "is at least",
  "<": "is below",
  "<=": "is at most",
};

export function operators(fact: Fact): Record<string, string> {
  if (fact.kind === "boolean") return { yes: "Yes", no: "No" };
  if (fact.kind === "present") return { yes: "Present", no: "Missing" };
  if (fact.kind === "number") return comparisons;
  return { "==": "is", "!=": "is not", yes: "Has a value", no: "Is missing" };
}

export function condition(fact: Fact): Condition {
  const op = fact.kind === "boolean" || fact.kind === "present" ? "yes" : "==";
  return { fact, op, value: fact.options[0] ?? (fact.kind === "number" ? "0" : "") };
}

export function needsValue(op: string) {
  return op !== "yes" && op !== "no";
}

function valid({ fact, op, value }: Condition) {
  if (!Object.hasOwn(operators(fact), op)) return false;
  if (!needsValue(op)) return true;
  if (fact.kind === "number") return /^\d+$/.test(value) && Number.isSafeInteger(Number(value));
  if (fact.kind === "choice") return fact.options.includes(value);
  return !!value.trim();
}

function expression(c: Condition) {
  const variable = { var: c.fact.key };
  if (c.op === "yes") return variable;
  if (c.op === "no") return { "!": variable };
  return { [c.op]: [variable, c.fact.kind === "number" ? Number(c.value) : c.value] };
}

export function encode(group: Group): string {
  if (!group.rows.length || !group.rows.every(valid)) return "";
  const expressions = group.rows.map(expression);
  return JSON.stringify(expressions.length === 1 ? expressions[0] : { [group.join]: expressions }, null, 2);
}

function pair(rule: unknown): [string, unknown] | undefined {
  if (!rule || typeof rule !== "object" || Array.isArray(rule)) return;
  const entries = Object.entries(rule);
  return entries.length === 1 ? entries[0] : undefined;
}

function read(rule: unknown, facts: Fact[]): Condition | undefined {
  const [op, arg] = pair(rule) ?? [];
  if (!op) return;
  const ref = op === "var" ? rule : op === "!" ? arg : Array.isArray(arg) && arg.length === 2 ? arg[0] : null;
  const [key, path] = pair(ref) ?? [];
  if (key !== "var") return;
  const fact = facts.find((f) => f.key === path);
  if (!fact) return;
  const c = condition(fact);
  if (op === "var" || op === "!") {
    c.op = op === "var" ? "yes" : "no";
  } else {
    if (!needsValue(op) || !Array.isArray(arg) || typeof arg[1] !== (fact.kind === "number" ? "number" : "string")) return;
    c.op = op;
    c.value = String(arg[1]);
  }
  return valid(c) ? c : undefined;
}

export function decode(raw: string, facts: Fact[]): Group | undefined {
  let rule: unknown;
  try {
    rule = JSON.parse(raw);
  } catch {
    return;
  }
  const [op, arg] = pair(rule) ?? [];
  const grouped = op === "and" || op === "or";
  const items: unknown[] = grouped ? (Array.isArray(arg) ? arg : []) : [rule];
  if (!items.length || items.length > 24 || (grouped && items.length === 1)) return;
  const rows = items.map((item) => read(item, facts));
  if (!rows.every((c): c is Condition => !!c)) return;
  return { join: op === "or" ? "or" : "and", rows };
}

export function describe(group: Group) {
  return group.rows.map(({ fact, op, value }) => {
    const label = operators(fact)[op]!;
    return [fact.label, label.toLowerCase(), needsValue(op) ? value : ""].join(" ").trim();
  });
}
