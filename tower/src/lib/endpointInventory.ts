// The fleet's AI inventory: MCP servers configured for coding agents, by agent and
// name, from each device's latest report.

export interface InventoryServer {
  agent: string;
  name: string;
  devices: number;
  /** Distinct configurations (fingerprints) across devices. */
  configurations: number;
  scopes: string[];
  transports: string[];
  launchers: string[];
  packages: string[];
  pins: Partial<Record<"pinned" | "unpinned" | "drifted", number>>;
  hosts: string[];
}

export interface InventoryAgent {
  agent: string;
  devices: number;
  /** Devices by coverage status (`protected`, `not_installed`, …). */
  statuses: Record<string, number>;
}

export interface InventoryPlugin {
  agent: string;
  name: string;
  devices: number;
  enabled: number;
  versions: string[];
  marketplaces: string[];
}

export interface InventorySkill {
  agent: string;
  name: string;
  /** `user`, or `plugin:<name>` for a skill a plugin ships. */
  source: string;
  devices: number;
}

export interface Inventory {
  servers: InventoryServer[];
  devices_reporting: number;
  devices_with_servers: number;
  agents: InventoryAgent[];
  plugins: InventoryPlugin[];
  skills: InventorySkill[];
}

/** Where a skill comes from, in words. */
export function skillSource(source: string): string {
  return source.startsWith("plugin:") ? `plugin ${source.slice(7)}` : "the user's own";
}

/** What needs a look: configured differently across devices, or drifted from a pin. */
export function attention(s: InventoryServer): string[] {
  const out: string[] = [];
  if (s.configurations > 1) out.push(`${s.configurations} configurations`);
  if ((s.pins.drifted ?? 0) > 0) out.push(`drifted on ${s.pins.drifted}`);
  return out;
}

/** The program or host, and package, in a few words. */
export function runs(s: InventoryServer): string {
  const where = [...s.launchers, ...s.packages].join(" ");
  return where || s.transports.join(", ");
}
