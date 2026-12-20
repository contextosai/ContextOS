import { useEffect, useRef, useState } from "react";
import { Link, Outlet, useLocation } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api, session, useMe } from "../lib/api";
import type { Posture } from "../lib/types";
import { ActionHost, Toasts } from "./actions";
import { useWorkloadAlerts } from "./WorkloadAlerts";
import { useInbox } from "../pages/Inbox";
import { useApprovalRequests } from "../pages/ApprovalRequests";
import { Badge, ErrorNote } from "./ui";
import { Icon } from "./Icon";
import { Navigation, Overlay, Search } from "./Navigation";

export function usePosture() {
  return useQuery({ queryKey: ["posture"], queryFn: () => api<Posture>("/api/posture"), refetchInterval: 15_000 });
}

function ThemeToggle() {
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem("contextos.tower.theme") ?? "system";
    } catch {
      return "system";
    }
  });
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("contextos.tower.theme", theme);
    } catch {
      /* tab only */
    }
  }, [theme]);
  const next = theme === "system" ? "dark" : theme === "dark" ? "light" : "system";
  return (
    <button
      className="ghost icon"
      title={`Switch to ${next} theme`}
      aria-label={`Switch to ${next} theme`}
      onClick={() => setTheme(next)}
    >
      <Icon name="theme" />
    </button>
  );
}

export function Shell() {
  const me = useMe();
  const posture = usePosture().data;
  const alerts = useWorkloadAlerts();
  const waivers = useQuery({
    queryKey: ["waivers"],
    queryFn: () => api<{ waivers: { status: string }[] }>("/api/waivers"),
    refetchInterval: 30_000,
  }).data;
  const inbox = useInbox().data;
  const approvalRequests = useApprovalRequests().data;
  const [overlay, setOverlay] = useState<"search" | "navigation" | null>(null);
  const { pathname } = useLocation();
  const main = useRef<HTMLElement>(null);
  const close = () => setOverlay(null);
  useEffect(() => {
    main.current?.scrollTo(0, 0);
    main.current?.focus({ preventScroll: true });
    document.title = (main.current?.querySelector("h1")?.textContent || "Governance") + " · ContextOS Tower";
  }, [pathname]);
  useEffect(() => {
    function shortcut(e: KeyboardEvent) {
      if (document.querySelector(".dialog, dialog[open]") || e.defaultPrevented) return;
      const typing = e.target instanceof HTMLElement && e.target.closest("input, textarea, select, [contenteditable]");
      if (((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") || (e.key === "/" && !typing)) {
        e.preventDefault();
        setOverlay("search");
      }
    }
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, []);
  const broken = posture?.sources.filter((s) => s.broken).length ?? 0;
  const counts = {
    "/inbox": (inbox?.open ?? 0) + Number(!!inbox?.rollout),
    "/approval-requests": approvalRequests?.requests.filter((r) => r.can_decide).length,
    "/findings": posture?.findings.by_severity.critical,
    "/activity": posture?.anomalies,
    "/waivers": waivers?.waivers.filter((w) => w.status === "requested").length,
    "/fleet": broken,
    "/revocations": posture?.sources.reduce((total, s) => total + s.revoked, 0),
  };

  return (
    <div className="shell">
      <a className="skip" href="#main">
        Skip to content
      </a>
      <aside className="rail">
        <Link to="/" className="brand">
          <img src="/tower/favicon.svg" alt="" />
          Tower <span>ContextOS</span>
        </Link>
        <Navigation counts={counts} />
      </aside>
      <header className="topbar">
        <button className="ghost icon compact-nav" aria-label="Open navigation" onClick={() => setOverlay("navigation")}>
          <Icon name="menu" size={21} />
        </button>
        <button
          className="search"
          onClick={() => setOverlay("search")}
          aria-label="Search Tower ⌘ K"
          aria-keyshortcuts="Control+k Meta+k"
        >
          <Icon name="search" />
          <span>
            Search <span className="hide-sm">Tower</span>
          </span>
          <kbd>⌘ K</kbd>
        </button>
        <div className="right row">
          {!alerts.error && !!alerts.data?.total && (
            <Link to="/fleet" className="hide-sm">
              <Badge tone={alerts.data.counts.expired ? "bad" : "warn"}>{alerts.data.total} workload alerts</Badge>
            </Link>
          )}
          {broken > 0 && (
            <Link to="/fleet">
              <Badge tone="bad">{broken} broken</Badge>
            </Link>
          )}
          {!me.data?.scope && (
            <Link to="/ask" className="ask-link" title={me.data?.intelligence ?? "AI setup"} aria-label="Ask Tower">
              <Icon name="ai" size={19} />
              <span className="hide-sm">Ask Tower</span>
            </Link>
          )}
          <ThemeToggle />
          <div className="identity">
            <span className="avatar">{me.data?.principal_id.slice(0, 2).toUpperCase()}</span>
            <div className="hide-sm">
              <strong>{me.data?.principal_id}</strong>
              <div className="small muted">
                {me.data?.roles.join(", ")} {me.data?.teams.join(", ")}
                {me.data?.visible_sources && ` · sources: ${me.data.visible_sources.join(", ") || "none"}`}
              </div>
            </div>
            <button className="ghost icon" title="Sign out" aria-label="Sign out" onClick={() => session.set(null)}>
              <Icon name="logout" />
            </button>
          </div>
        </div>
      </header>
      <main className="main" id="main" ref={main} tabIndex={-1}>
        <div className="content">
          <ErrorNote error={me.error} />
          <Outlet />
        </div>
      </main>
      {overlay === "search" && <Search close={close} />}
      {overlay === "navigation" && (
        <Overlay drawer label="Navigation" close={close}>
          <div className="brand">
            <img src="/tower/favicon.svg" alt="" /> Tower
            <button className="ghost icon right" aria-label="Close navigation" onClick={close}>
              <Icon name="close" />
            </button>
          </div>
          <Navigation counts={counts} onSelect={close} />
        </Overlay>
      )}
      <ActionHost />
      <Toasts />
    </div>
  );
}
