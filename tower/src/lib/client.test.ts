import { MutationObserver, onlineManager } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, download } from "./api";
import { queryClient } from "./client";

afterEach(() => {
  onlineManager.setOnline(true);
  vi.unstubAllGlobals();
});

describe("while the browser is offline", () => {
  it("a read fails instead of waiting without a word", async () => {
    onlineManager.setOnline(false);
    const read = queryClient().fetchQuery({ queryKey: ["revocations"], queryFn: () => Promise.reject(new Error("Failed to fetch")), retry: false });
    await expect(read).rejects.toThrow("Failed to fetch");
  });

  it("a change is refused now, not sent when the connection returns", async () => {
    onlineManager.setOnline(false);
    const change = new MutationObserver(queryClient(), { mutationFn: () => Promise.reject(new Error("Failed to fetch")) });
    await expect(change.mutate()).rejects.toThrow("Failed to fetch");
  });

  it("the error says so in plain words", async () => {
    vi.stubGlobal("fetch", () => Promise.reject(new TypeError("Failed to fetch")));
    await expect(api("/api/revocations")).rejects.toMatchObject({ code: "unreachable", message: "Tower did not answer. Check your connection." });
    await expect(download("/api/spend?format=csv", "spend.csv")).rejects.toMatchObject({ code: "unreachable" });
  });
});
