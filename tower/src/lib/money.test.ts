import { describe, expect, it } from "vitest";
import { formatAmount } from "./money";

const shown = (minor_units: number, currency: string) => formatAmount({ minor_units, currency }, "en-US").replace(/\s/g, " ");

describe("formatAmount", () => {
  it("divides by the currency's own decimals, not always by 100", () => {
    expect(shown(420_000, "INR")).toBe("₹4,200.00 INR");
    expect(shown(1_845_000, "USD")).toBe("$18,450.00 USD");
    expect(shown(58_000, "JPY")).toBe("¥58,000 JPY");
    expect(shown(12_500, "KWD")).toBe("KWD 12.500");
  });

  it("follows ISO 4217 where the browser writes prices without decimals", () => {
    expect(shown(5_800_000, "HUF")).toBe("HUF 58,000.00");
    expect(shown(5_800_000, "IDR")).toBe("IDR 58,000.00");
  });

  it("does not guess when the code is not a currency", () => {
    expect(shown(500, "points")).toBe("500 minor units of points");
  });
});
