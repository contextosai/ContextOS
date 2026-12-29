import type { ComponentType } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createMemoryRouter, RouterProvider } from "react-router";
import { QueryClientProvider } from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { queryClient } from "../lib/client";
import { Empty } from "../components/ui";

const { tower } = vi.hoisted(() => ({ tower: { error: null as Error | null } }));

// Tower has answered nothing: every read is still running, or has failed.
vi.mock("@tanstack/react-query", async (original) => {
  const unanswered = () => ({
    data: undefined, error: tower.error, dataUpdatedAt: 0, isPending: !tower.error, isLoading: !tower.error, isError: !!tower.error,
    isSuccess: false, isFetching: !tower.error, hasNextPage: false, refetch: () => {}, fetchNextPage: () => {},
  });
  return { ...(await original<object>()), useQuery: unanswered, useInfiniteQuery: unanswered };
});
vi.mock("../lib/api", async (original) => ({
  ...(await original<object>()),
  useMe: () => ({ data: { principal_id: "ana", roles: ["admin"], teams: [], intelligence: null }, isPending: false }),
}));

// Every page, so that a new one is covered too.
const pages = Object.entries(import.meta.glob<Record<string, ComponentType>>(["./*.tsx", "!./*.test.tsx", "!./NotFound.tsx", "!./SignIn.tsx"], { eager: true }))
  .map(([file, module]) => [file.slice(2, -4), module] as const)
  .map(([name, module]) => [name, module[name]!] as const);

const text = (html: string) => html.replace(/<[^>]+>/g, "|").replace(/&#x27;/g, "'");
const render = (Page: ComponentType) =>
  renderToStaticMarkup(
    <QueryClientProvider client={queryClient()}>
      <RouterProvider router={createMemoryRouter([{ path: "*", element: <Page /> }])} />
    </QueryClientProvider>,
  );

describe.each([["is still answering", null, "Checking…"], ["cannot be reached", new Error("Failed to fetch"), "Couldn't check"]])("while Tower %s", (_, error, says) => {
  beforeEach(() => void (tower.error = error));

  it.each(pages)("%s does not say that nothing is there", (_name, Page) => {
    const html = render(Page);
    const claims = [...html.matchAll(/class="empty"[^>]*><strong>(.*?)<\/strong>/g)].map((m) => text(m[1]!));
    // The one that asks for a choice claims nothing.
    expect(claims.filter((c) => c !== says && c !== "Pick a case on the left")).toEqual([]);
    expect(text(html).match(/(?:^|[|( ])0(?:[|) %]|$).{0,30}/g) ?? []).toEqual([]);
  });
});

describe("a list without rows", () => {
  const said = (read: { data: unknown; error: unknown }) =>
    text(renderToStaticMarkup(<Empty title="Nothing is revoked" of={{ ...read, dataUpdatedAt: Date.now() - 180_000 }}>Every agent is in service.</Empty>));

  it("is described once Tower has answered", () => {
    expect(said({ data: [], error: null })).toMatch(/Nothing is revoked.*Every agent is in service/);
  });

  it("carries its age once Tower stops answering", () => {
    expect(said({ data: [], error: new Error("Failed to fetch") })).toMatch(/Nothing is revoked.*As of 3m ago/);
  });
});
