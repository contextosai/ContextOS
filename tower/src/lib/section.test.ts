import { expect, it } from "vitest";
import { sectionOf } from "./section";

it("names the section a page belongs to", () => {
  const menu = ["/", "/agents", "/endpoints", "/endpoints/policies", "/endpoints/rollouts"];
  const of = (path: string) => sectionOf(path, menu);
  expect(["/", "/agents", "/agents/acme%2Frefund.bot"].map(of)).toEqual(["/", "/agents", "/agents"]);
  expect(["/endpoints", "/endpoints/activity", "/endpoints/dev-1"].map(of)).toEqual(["/endpoints", "/endpoints", "/endpoints"]);
  expect(["/endpoints/policies", "/endpoints/policies/new", "/endpoints/rollouts"].map(of)).toEqual(["/endpoints/policies", "/endpoints/policies", "/endpoints/rollouts"]);
  expect([of("/ask"), of("/endpointsx")]).toEqual([undefined, undefined]);
});
