import { Link, Outlet, useLocation } from "react-router";
import { sectionOf } from "../lib/section";

const PAGES: [path: string, label: string][] = [
  ["/endpoints", "Devices"],
  ["/endpoints/findings", "Findings"],
  ["/endpoints/inventory", "Inventory"],
  ["/endpoints/activity", "Activity"],
  ["/endpoints/resources", "Resource use"],
  ["/endpoints/enrollment", "Enrollment"],
  ["/endpoints/policies", "Policies"],
  ["/endpoints/suggestions", "Suggestions"],
  ["/endpoints/rollouts", "Rollouts"],
];

/** The coding-agent pages, under tabs that stay in place from one to the next. */
export function EndpointSection() {
  const current = sectionOf(useLocation().pathname, PAGES.map(([to]) => to));
  return (
    <>
      <nav className="tabs endpoint-links" aria-label="Coding agents">
        {PAGES.map(([to, label]) => (
          <Link key={to} to={to} aria-current={to === current ? "page" : undefined}>
            {label}
          </Link>
        ))}
      </nav>
      <Outlet />
    </>
  );
}
