// What ContextOS itself uses on developers' machines: per device, and the fleet's
// daily averages.

export interface ResourceDay {
  date: string;
  devices: number;
  /** 1000 is one CPU core, averaged over the day's reports. */
  cpu_millicores: number | null;
  rss_kb: number | null;
  p95_ms: number | null;
  hook_calls: number;
}

export interface DeviceResources {
  device_id: string;
  hostname: string;
  at: string;
  cpu_millicores: number;
  cpu_estimated: boolean;
  rss_kb: number | null;
  service_rss_kb: number | null;
  hook_p95_ms: number | null;
  hook_calls: number;
  window_secs: number;
}

export interface ResourcesView {
  series: ResourceDay[];
  devices: DeviceResources[];
}

/** Millicores as a share of one core. */
export function cpu(millicores: number | null | undefined): string {
  if (millicores === null || millicores === undefined) return "—";
  const pct = millicores / 10;
  return `${pct < 1 && pct > 0 ? pct.toFixed(1) : Math.round(pct)}% of a core`;
}

/** KiB as MB. */
export function mb(kb: number | null | undefined): string {
  return kb === null || kb === undefined ? "—" : `${Math.round(kb / 1024)} MB`;
}

/** The mean of the days that have a figure. */
export function overall(series: ResourceDay[], pick: (d: ResourceDay) => number | null): number | null {
  const vals = series.map(pick).filter((v): v is number => v !== null);
  return vals.length ? Math.round(vals.reduce((a, b) => a + b, 0) / vals.length) : null;
}
