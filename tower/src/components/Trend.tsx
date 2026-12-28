import { useState, type PointerEvent } from "react";
import { n } from "../lib/format";
import { Spark, type Plane } from "./ui";

/** One day, or one hour, of a chart. A null value means there is no figure for it. */
export interface Point {
  when: string;
  value: number | null;
}

type Figure = Point & { value: number };

/** A line over time that can be read: its highest value, its first and last day, and the
 *  value of the day pointed at. `what` names it to a screen reader. */
export function Trend({ what, points, plane, format = n }: { what: string; points: Point[]; plane?: Plane; format?: (value: number) => string }) {
  const [at, setAt] = useState<number | null>(null);
  const figures = points.filter((p): p is Figure => p.value !== null);
  if (!figures.length) return <p className="muted small">No figures yet.</p>;
  const highest = figures.reduce((a, b) => (b.value > a.value ? b : a));
  const last = figures[figures.length - 1]!;
  const flat = highest.value === 0 ? `${format(0)} throughout` : undefined;
  const point = at === null ? undefined : points[at];
  const read = (p: Point) => `${p.when}: ${p.value === null ? "no figure" : format(p.value)}`;
  const follow = (e: PointerEvent<HTMLDivElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    const share = (e.clientX - box.left) / Math.max(1, box.width);
    setAt(Math.min(points.length - 1, Math.max(0, Math.round(share * (points.length - 1)))));
  };
  return (
    <div
      className="trend"
      role="img"
      aria-label={`${what}, ${points[0]!.when} to ${points[points.length - 1]!.when}. ${flat ?? `Highest ${format(highest.value)}, ${highest.when}. Latest ${format(last.value)}, ${last.when}`}.`}
    >
      <div className="trend-read">{point ? read(point) : flat ?? `Highest ${format(highest.value)} · ${highest.when}`}</div>
      <div className="trend-plot" onPointerMove={follow} onPointerDown={follow} onPointerLeave={() => setAt(null)}>
        <Spark values={points.map((p) => p.value)} plane={plane} />
        {at !== null && points.length > 1 && <span style={{ left: `${(at / (points.length - 1)) * 100}%` }} />}
      </div>
      <div className="trend-ends">
        <span>{points[0]!.when}</span>
        {points.length > 1 && <span>{points[points.length - 1]!.when}</span>}
      </div>
    </div>
  );
}
