// Who can use Tower, with which roles, and whose coding-agent devices are whose.

export interface RoleInfo {
  role: string;
  grants: string;
  people: number;
}

export interface Person {
  principal_id: string;
  roles: string[];
  teams: string[];
  /** "key" (an API key in Tower's configuration) and/or "sso" (signed in). */
  via: string[];
  /** Seconds since the Unix epoch, as this Tower replica last saw them. */
  last_seen: number | null;
}

export interface DeviceUser {
  user: string | null;
  devices: { id: string; hostname: string; os: string; revoked: boolean }[];
}

export interface Users {
  roles: RoleInfo[];
  people: Person[];
  sso_groups: { group: string; roles: string[]; teams: string[] }[];
  device_users: DeviceUser[];
  sso: boolean;
}

/** People holding `role` (admin holds every role), filtered by text. */
export function filterPeople(people: Person[], role: string, text: string): Person[] {
  const q = text.trim().toLowerCase();
  return people.filter(
    (p) =>
      (role === "all" || p.roles.includes(role) || p.roles.includes("admin")) &&
      (!q || `${p.principal_id} ${p.teams.join(" ")}`.toLowerCase().includes(q)),
  );
}

/** How a person signs in, in words. */
export function signsIn(p: Person): string {
  return p.via.map((v) => (v === "sso" ? "single sign-on" : "API key")).join(" and ");
}
