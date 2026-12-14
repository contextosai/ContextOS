import { describe as group, expect, it } from "vitest";
import { cpu, mb, overall, type ResourceDay } from "./endpointResources";

const day = (cpu_millicores: number | null): ResourceDay => ({ date: "d", devices: 1, cpu_millicores, rss_kb: 2048, p95_ms: 40, hook_calls: 3 });

group("ContextOS resources", () => {
  it("reads millicores and KiB", () => {
    expect(cpu(5)).toBe("0.5% of a core");
    expect(cpu(250)).toBe("25% of a core");
    expect(cpu(null)).toBe("—");
    expect(mb(51200)).toBe("50 MB");
  });

  it("averages only the days with figures", () => {
    expect(overall([day(10), day(null), day(30)], (d) => d.cpu_millicores)).toBe(20);
    expect(overall([day(null)], (d) => d.cpu_millicores)).toBeNull();
  });
});
