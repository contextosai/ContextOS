const paths = {
  overview: "M3 3h7v9H3z M14 3h7v5h-7z M3 16h7v5H3z M14 12h7v9h-7z",
  inbox: "M3 13l3-9h12l3 9v7H3z M3 13h5l2 3h4l2-3h5",
  finding: "M12 3L2 20h20z M12 9v4m0 3v.4",
  activity: "M2 12h5l3-9 4 18 3-9h5",
  agents: "M5 7h14q2 0 2 2v9q0 2-2 2H5q-2 0-2-2V9q0-2 2-2 M12 3v4M8 12v2m8-2v2M1 11v4m22-4v4",
  layers: "M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5",
  access: "M14 14a6 6 0 1 0-4-4l-8 8v4h4l1-3h3v-3zM17 7h.1",
  spend: "M3 3v18h18M8 15v-3m5 3V6m5 9V9",
  folder: "M3 6q0-2 2-2h5l2 3h9v13H3z",
  policy: "M5 3h10l4 4v14H5zM14 3v5h5M9 12h6m-6 4h4",
  shield: "M12 2l8 3v6q0 7-8 11-8-4-8-11V5zM8.5 11.5l2.5 2.5 5-5",
  release: "M6 3a3 3 0 1 0 .01 0M6 15a3 3 0 1 0 .01 0M18 3a3 3 0 1 0 .01 0M6 9v6M18 9q0 4-6 4t-6 3",
  approvals: "M8 4H4v17h16V4h-4M8 2h8v4H8zM8 13l3 3 5-6",
  waiver: "M5 3h14M5 21h14M7 3v5l4 4-4 4v5M17 3v5l-4 4 4 4v5",
  devices: "M4 4h16v13H4zM2 20h20",
  server: "M3 4h18v6H3zM3 14h18v6H3zM7 7h1m-1 10h1",
  stop: "M5 5l14 14M12 2a10 10 0 1 0 .01 0",
  journal: "M6 3h14v18H6q-3 0-3-3V6q0-3 3-3M3 18q0-3 3-3h14M8 7h7m-7 4h4",
  users: "M9 4a4 4 0 1 0 .01 0M2 21v-2q0-4 7-4t7 4v2M16 4q6 4 0 8m2 3q4 1 4 6",
  ai: "M10 3q1 8 9 9-8 1-9 9-1-8-9-9 8-1 9-9M19 2v6m-3-3h6m-2 12v5m-2.5-2.5h5",
  search: "M10 3a7 7 0 1 0 .01 0M15 15l6 6",
  menu: "M3 6h18M3 12h18M3 18h18",
  close: "M5 5l14 14M5 19L19 5",
  logout: "M10 3H4v18h6M9 12h12m-5-5 5 5-5 5",
  theme: "M12 3a9 9 0 1 0 .01 0M12 3v18M15 4v16m3-14v12",
  arrow: "M4 12h16m-6-6 6 6-6 6",
  plus: "M12 4v16M4 12h16",
  download: "M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5",
  refresh: "M20 10a8 8 0 1 0-1 6M20 4v6h-6",
};

export type IconName = keyof typeof paths;

export function Icon({ name, size = 17 }: { name: IconName; size?: number }) {
  return (
    <svg
      aria-hidden="true"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d={paths[name]} />
    </svg>
  );
}
