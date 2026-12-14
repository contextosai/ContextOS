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

export interface Inventory {
  servers: InventoryServer[];
  devices_reporting: number;
  devices_with_servers: number;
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
