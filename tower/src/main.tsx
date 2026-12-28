import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router";
import { QueryClientProvider } from "@tanstack/react-query";
import "./tower.css";
import { session, useToken } from "./lib/api";
import { queryClient } from "./lib/client";
import { EndpointSection } from "./components/EndpointSection";
import { Shell } from "./components/Shell";
import { SignIn } from "./pages/SignIn";
import { Readiness } from "./pages/Readiness";
import { Posture } from "./pages/Posture";
import { Agents } from "./pages/Agents";
import { Inventory } from "./pages/Inventory";
import { AccessReview } from "./pages/AccessReview";
import { Cases } from "./pages/Cases";
import { Compliance } from "./pages/Compliance";
import { Agent } from "./pages/Agent";
import { FindingsPage } from "./pages/FindingsPage";
import { Activity } from "./pages/Activity";
import { Guardrails } from "./pages/Guardrails";
import { Waivers } from "./pages/Waivers";
import { Inbox } from "./pages/Inbox";
import { Ask } from "./pages/Ask";
import { Fleet } from "./pages/Fleet";
import { Revocations } from "./pages/Revocations";
import { Journal } from "./pages/Journal";
import { Users } from "./pages/Users";
import { Spend } from "./pages/Spend";
import { Approvals } from "./pages/Approvals";
import { ApprovalRequests } from "./pages/ApprovalRequests";
import { NotFound } from "./pages/NotFound";
import { Endpoints } from "./pages/Endpoints";
import { EndpointDevice } from "./pages/EndpointDevice";
import { EndpointActivity } from "./pages/EndpointActivity";
import { EndpointInventory } from "./pages/EndpointInventory";
import { EndpointResources } from "./pages/EndpointResources";
import { EndpointFindings } from "./pages/EndpointFindings";
import { EndpointFindingPage } from "./pages/EndpointFindingPage";
import { EndpointSuggestions } from "./pages/EndpointSuggestions";
import { PolicyStudio } from "./pages/PolicyStudio";
import { EndpointPolicies } from "./pages/EndpointPolicies";
import { EndpointRollouts } from "./pages/EndpointRollouts";
import { EndpointEnrollment } from "./pages/EndpointEnrollment";

const client = queryClient();

session.subscribe(() => {
  if (!session.token()) client.clear();
});

const router = createBrowserRouter(
  [
    {
      element: <Shell />,
      children: [
        { index: true, element: <Posture /> },
        { path: "readiness", element: <Readiness /> },
        { path: "agents", element: <Agents /> },
        { path: "agents/:key", element: <Agent /> },
        { path: "inventory", element: <Inventory /> },
        { path: "access-review", element: <AccessReview /> },
        { path: "compliance", element: <Compliance /> },
        { path: "cases", element: <Cases /> },
        { path: "findings", element: <FindingsPage /> },
        { path: "activity", element: <Activity /> },
        { path: "spend", element: <Spend /> },
        { path: "approvals", element: <Approvals /> },
        { path: "approval-requests", element: <ApprovalRequests /> },
        { path: "guardrails", element: <Guardrails /> },
        { path: "waivers", element: <Waivers /> },
        { path: "inbox", element: <Inbox /> },
        { path: "ask", element: <Ask /> },
        { path: "fleet", element: <Fleet /> },
        {
          element: <EndpointSection />,
          children: [
            { path: "endpoints", element: <Endpoints /> },
            { path: "endpoints/activity", element: <EndpointActivity /> },
            { path: "endpoints/inventory", element: <EndpointInventory /> },
            { path: "endpoints/resources", element: <EndpointResources /> },
            { path: "endpoints/findings", element: <EndpointFindings /> },
            { path: "endpoints/findings/:id", element: <EndpointFindingPage /> },
            { path: "endpoints/suggestions", element: <EndpointSuggestions /> },
            { path: "endpoints/enrollment", element: <EndpointEnrollment /> },
            { path: "endpoints/:id", element: <EndpointDevice /> },
          ],
        },
        { path: "endpoints/policies/new", element: <PolicyStudio /> },
        { path: "endpoints/policies", element: <EndpointPolicies /> },
        { path: "endpoints/rollouts", element: <EndpointRollouts /> },
        { path: "revocations", element: <Revocations /> },
        { path: "journal", element: <Journal /> },
        { path: "users", element: <Users /> },
        { path: "*", element: <NotFound /> },
      ],
    },
  ],
  { basename: "/tower" },
);

function App() {
  const token = useToken();
  return token ? <RouterProvider router={router} /> : <SignIn />;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={client}>
      <App />
    </QueryClientProvider>
  </StrictMode>,
);
