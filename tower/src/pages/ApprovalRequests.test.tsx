import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { type ApprovalRequest, decision } from "./ApprovalRequests";

const request: ApprovalRequest = {
  id: "apr_1", source: "support-eu", capability: "adp_payments.issue_refund", role: "finance_lead", requester: "maya", run_id: "run_7",
  opened_at: "2026-12-27T08:00:00Z", expires_at: "2027-01-03T08:00:00Z", status: "open", expired: false, decision: null, reason: null,
  tiers: [{ approvers: ["ana"] }], tiers_reached: 1, can_decide: true, on_behalf_of: null,
  arguments: { order_id: "ord_20503", customer_id: "cus_2207", amount_minor: 58000, notify: false, address: { city: "Osaka" } },
  amount: { minor_units: 58000, currency: "JPY" },
};
const said = (r: ApprovalRequest, approve: boolean) =>
  renderToStaticMarkup(<>{decision(r, approve).description}</>).replace(/<[^>]+>/g, " ").replace(/&quot;/g, '"').replace(/\s+/g, " ");

describe("deciding an approval request", () => {
  it("names the amount in the title and on the button", () => {
    const spec = decision(request, true);
    expect(spec.title).toMatch(/^Approve .*58,000.* JPY\?$/);
    expect(spec.submit).toMatch(/^Approve .*58,000.* JPY$/);
    expect(decision(request, false).submit).toMatch(/^Deny .*58,000.* JPY$/);
  });

  it("repeats every argument of the exact call, and who asked", () => {
    for (const approve of [true, false])
      for (const fact of ["adp_payments.issue_refund", "ord_20503", "cus_2207", "58000", "false", "Osaka", "maya", "run_7", "support-eu"])
        expect(said(request, approve)).toContain(fact);
  });

  it("names the action when no money is involved", () => {
    const spec = decision({ ...request, capability: "adp_directory.add_member", amount: null }, true);
    expect(spec.title).toBe("Approve adp_directory.add_member?");
    expect(spec.submit).toBe("Approve");
  });
});
