// Amounts travel as whole minor units of an ISO 4217 currency: 420000 INR is 4,200.00
// rupees, but 58000 JPY is 58,000 yen, because the yen has no smaller unit.

/** The currencies ISO 4217 does not give two decimals. The browser's own digits are no
 *  substitute: they follow how prices are usually written, so it uses none for the
 *  forint or the rupiah, which have two. */
const DECIMALS: Record<string, number> = Object.fromEntries(
  (
    [
      [0, "BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF"],
      [3, "BHD IQD JOD KWD LYD OMR TND"],
      [4, "CLF UYW"],
    ] as const
  ).flatMap(([digits, codes]) => codes.split(" ").map((code) => [code, digits])),
);

export interface Amount {
  minor_units: number;
  currency: string;
}

/** An amount as a person reads it, always with its currency code: a symbol alone does
 *  not say which dollar or yen. */
export function formatAmount({ minor_units, currency }: Amount, locale?: string): string {
  const digits = DECIMALS[currency] ?? 2;
  let text: string;
  try {
    text = new Intl.NumberFormat(locale, {
      style: "currency",
      currency,
      minimumFractionDigits: digits,
      maximumFractionDigits: digits,
    }).format(minor_units / 10 ** digits);
  } catch {
    // Not a currency code: say exactly what was sent rather than guess its decimals.
    return `${minor_units} minor units of ${currency}`;
  }
  return text.includes(currency) ? text : `${text} ${currency}`;
}
