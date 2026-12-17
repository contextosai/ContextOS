import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import type { Draft } from "../lib/endpointPolicies";
import type { Comparison } from "./Scenarios";

export const policies = "/endpoints/policies";
export const draftsPath = "/api/endpoints/policy-drafts";
export const invalidations = [["endpoint-policies"], ["endpoint-drafts"], ["endpoints"], ["endpoint-rollouts"]];

export function useDrafts() {
  return useQuery({ queryKey: ["endpoint-drafts"], queryFn: () => api<{ drafts: Draft[] }>(draftsPath) });
}

export type Edit = { key: string; value: string };
export type Control = Edit & { label: string; options: string[] };
export type Preview = {
  text: string;
  policy_id: string;
  policy_digest: string;
  mode: string;
  profile: string;
  controls: Control[];
  changes: { key: string; label: string; from: string; to: string; relaxed: boolean }[];
  other_changes: string[];
  warnings: string[];
  scenarios?: Comparison;
  history?: { days: number; complete: boolean; scanned: number; by_key: Record<string, number>; shadow_flags: number } | null;
  assistant?: { summary: string; questions: string[]; model: string };
};

export function preview(text: string, baseline: string, edits: Edit[] = [], review = false) {
  return api<Preview>(draftsPath + "/preview", { body: { text, baseline, edits, history: review, scenarios: review } });
}

export function assist(text: string, intent: string) {
  return api<Preview>(draftsPath + "/assist", { body: { text, intent } });
}

export function initialText(name: string) {
  return `id = ${JSON.stringify(name)}\nprofile = "managed"\nmode = "shadow"\n`;
}

export const validName = (name: string) => /^[a-zA-Z0-9._-]{1,64}$/.test(name);
export const readable = (s: string) => s.replaceAll("_", " ").replace(/^./, (first) => first.toUpperCase());

export const starters = [
  { label: "Managed baseline", description: "Observe device decisions with the standard controls.", edits: [] },
  {
    label: "Protect source code",
    description: "Block protected pushes, Git hook bypasses and unapproved uploads.",
    edits: ["git.push_protected", "git.skip_hooks", "network.unknown_upload"].map((key) => ({ key, value: "deny" })),
  },
  {
    label: "Restrict sensitive data",
    description: "Block credential reads and secrets in arguments or files. Keep only local metadata.",
    edits: [
      ...["files.sensitive_reads", "secrets.in_arguments", "secrets.into_files"].map((key) => ({ key, value: "deny" })),
      { key: "privacy.capture", value: "metadata" },
    ],
  },
  {
    label: "Restrict infrastructure",
    description: "Block privilege escalation, remote shells and destructive cloud changes.",
    edits: ["rules.privilege_escalation", "rules.remote_shell", "rules.cloud_destroy"].map((key) => ({ key, value: "deny" })),
  },
];

export function downloadText(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/toml" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name + ".toml";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
