import { useEffect, useRef, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useLocation, useNavigate } from "react-router";
import { enc, SCOPED_PAGES, useMe } from "../lib/api";
import { apiAll } from "../lib/paging";
import { sectionOf } from "../lib/section";
import type { AgentRow } from "../lib/types";
import { Icon, type IconName } from "./Icon";

type Destination = [path: string, label: string, icon: IconName];
const sections: [string, Destination[]][] = [
  [
    "Workspace",
    [
      ["/", "Overview", "overview"],
      ["/readiness", "Rollout readiness", "approvals"],
      ["/inbox", "Inbox", "inbox"],
      ["/approval-requests", "Approve", "approvals"],
      ["/findings", "Findings", "finding"],
      ["/cases", "Cases", "folder"],
      ["/activity", "Activity", "activity"],
    ],
  ],
  [
    "Policies",
    [
      ["/endpoints/policies", "Endpoint policies", "policy"],
      ["/endpoints/rollouts", "Rollouts", "release"],
      ["/guardrails", "Guardrails", "shield"],
      ["/approvals", "Approvals", "approvals"],
      ["/waivers", "Waivers", "waiver"],
    ],
  ],
  [
    "Fleet",
    [
      ["/agents", "Agents", "agents"],
      ["/endpoints", "Coding agents", "devices"],
      ["/inventory", "Inventory", "layers"],
      ["/fleet", "Runtimes", "server"],
      ["/spend", "Spend", "spend"],
      ["/revocations", "Revocations", "stop"],
    ],
  ],
  [
    "Assurance",
    [
      ["/access-review", "Access review", "access"],
      ["/compliance", "Compliance", "shield"],
      ["/journal", "Journal", "journal"],
      ["/users", "Users", "users"],
    ],
  ],
];
const destinations: Destination[] = [
  ...sections.flatMap(([, pages]) => pages),
  ["/ask", "Ask Tower", "ai"],
  ["/endpoints/suggestions", "Policy suggestions", "ai"],
  ["/endpoints/findings", "Coding agent findings", "finding"],
  ["/endpoints/activity", "Endpoint activity", "activity"],
  ["/endpoints/enrollment", "Enrollment", "devices"],
  ["/endpoints/resources", "Resource use", "spend"],
  ["/endpoints/inventory", "Endpoint inventory", "layers"],
];

export function Navigation({ counts, onSelect }: { counts: Record<string, number | undefined>; onSelect?: () => void }) {
  const limited = !!useMe().data?.scope;
  const shown = sections
    .map(([title, pages]) => [title, pages.filter(([to]) => !limited || SCOPED_PAGES.includes(to))] as const)
    .filter(([, pages]) => pages.length > 0);
  const current = sectionOf(useLocation().pathname, shown.flatMap(([, pages]) => pages.map(([to]) => to)));
  return (
    <nav aria-label="Main navigation" className="nav">
      {shown.map(([title, pages]) => (
        <div key={title}>
          <div className="nav-label">{title}</div>
          {pages.map(([to, label, icon]) => (
            <Link key={to} to={to} className={to === current ? "active" : ""} aria-current={to === current ? "page" : undefined} onClick={onSelect}>
              <Icon name={icon} /> {label}
              {!!counts[to] && <span className="count">{counts[to]}</span>}
            </Link>
          ))}
        </div>
      ))}
    </nav>
  );
}

export function Overlay({
  label,
  close,
  children,
  drawer,
}: {
  label: string;
  close: () => void;
  children: ReactNode;
  drawer?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    dialog.querySelector("input")?.focus();
    return () => dialog.close();
  }, []);
  return (
    <dialog
      ref={ref}
      className={drawer ? "drawer" : "palette"}
      aria-label={label}
      onCancel={close}
      onClick={(e) => {
        if (e.target === e.currentTarget) close();
      }}
    >
      <div>{children}</div>
    </dialog>
  );
}

export function Search({ close }: { close: () => void }) {
  const [q, setQ] = useState("");
  const navigate = useNavigate();
  const limited = !!useMe().data?.scope;
  const agents = useQuery({ queryKey: ["agents", ""], queryFn: () => apiAll<{ agents: AgentRow[] }>("/api/agents", "agents") });
  const term = q.trim().toLowerCase();
  const results: Destination[] = [
    ...destinations
      .filter(([to]) => !limited || SCOPED_PAGES.includes(to))
      .filter(([, label]) => (label === "Overview" ? "overview posture" : label.toLowerCase()).includes(term)),
    ...(agents.data?.agents ?? [])
      .filter((a) => term && [a.key, a.owner, a.team, a.purpose, a.business_unit].some((v) => v?.toLowerCase().includes(term)))
      .map((a): Destination => ["/agents/" + enc(a.key), a.key, "agents"]),
  ].slice(0, 40);
  return (
    <Overlay label="Search Tower" close={close}>
      <div className="row search-field">
        <Icon name="search" size={20} />
        <input
          type="search"
          className="grow"
          aria-label="Search pages and agents"
          placeholder="Find a page, agent, owner or team"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && results[0]) {
              navigate(results[0][0]);
              close();
            }
            if (e.key === "ArrowDown") document.querySelector<HTMLAnchorElement>(".palette a")?.focus();
          }}
        />
        <button className="ghost" aria-label="Close search" onClick={close}>
          <Icon name="close" />
        </button>
      </div>
      <div
        className="results"
        onKeyDown={(e) => {
          const links = [...e.currentTarget.querySelectorAll("a")];
          const index = links.indexOf(e.target as HTMLAnchorElement);
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            if (index === 0 && e.key === "ArrowUp") document.querySelector<HTMLInputElement>(".palette input")?.focus();
            else links[index + (e.key === "ArrowUp" ? -1 : 1)]?.focus();
          }
        }}
      >
        {results.map(([to, name, icon]) => (
          <Link key={to} to={to} onClick={close}>
            <Icon name={icon} />
            {name}
          </Link>
        ))}
        {!results.length && (
          <p role="status">{agents.isPending ? "Looking up agents…" : agents.isError ? "Agent search unavailable" : "No matches"}</p>
        )}
      </div>
    </Overlay>
  );
}
