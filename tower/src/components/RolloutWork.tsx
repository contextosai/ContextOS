import { Link } from "react-router";
import { enc } from "../lib/api";
import { PAGE, type Work } from "../lib/endpointRollouts";
import { ago, n } from "../lib/format";
import { Badge, Card } from "./ui";

const steps: Record<Work["action"], string> = {
  review: "Review requested",
  start: "Ready to start",
  observe: "Monitor pilot",
  investigate: "Investigate rollout",
  promote: "Ready to promote",
  verify: "Verify delivery",
};

export function RolloutLink({ id, ticket }: { id: string; ticket: string }) {
  return <Link to={`${PAGE}?id=${enc(id)}`} style={{ overflowWrap: "anywhere" }}>{ticket}</Link>;
}

export function RolloutWork({ work }: { work: Work }) {
  const progress = `${n(work.completed)} of ${n(work.total)}`;
  const details: Record<Work["action"], string> = {
    review: "Check the signed changes and rollout plan before you decide.",
    start: "Review complete. Start the approved plan in the change window.",
    observe: `${progress} pilot devices have qualified.`,
    investigate: "Check the release, assignments and device reports before proceeding.",
    promote: "All pilot devices have qualified. Confirm the change before publishing.",
    verify: `${progress} devices last reported the fleet default.`,
  };
  return (
    <Card title="Coding-agent policy">
      <div className="row wrap">
        <Badge tone={work.action === "investigate" ? "bad" : "info"}>{steps[work.action]}</Badge>
        <RolloutLink id={work.id} ticket={work.ticket} />
        <span className="small faint" style={{ overflowWrap: "anywhere" }}>
          Requested by {work.by} · Updated {ago(work.since)}
        </span>
      </div>
      <div className="small">{details[work.action]}</div>
    </Card>
  );
}
