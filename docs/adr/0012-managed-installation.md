# ADR 0012: Managed installation and the system pin

Status: accepted

## Context

A managed endpoint ([ADR 0009](0009-endpoint-service.md), [ADR 0010](0010-protected-endpoint-state.md))
runs the endpoint service as its own user, on state the agents' users cannot reach.
Until now an administrator assembled it by hand: users, directories, a service
definition, and managed hooks printed by `ctx endpoint install --scope managed`.

An independent review found that this arrangement could be bypassed from the agent's
own environment. Hooks run with the agent's environment, and the hook took its state
directory from `CONTEXTOS_ENDPOINT_HOME` (or `HOME`), its socket from
`CONTEXTOS_ENDPOINT_SOCKET`, and trusted a socket owned by its own user. An agent that
set those variables could point its hook at a `shadow` policy of its own, or at a
socket it served itself, and every guarantee of the `managed` and `high_assurance`
profiles fell away. The printed managed hooks did not pin them.

## Decision

**The system pin.** `ctx endpoint system install` writes a pin,
`/etc/contextos/endpoint.json` on Linux and
`/Library/Application Support/ContextOS/endpoint.json` on macOS
(`contextos.endpoint.system.v1`). It names the state directory, the socket, the
service's uid and the installed executable. The pin, and every directory on the way
to it, must be owned by root and writable by no one else, and the pin must be a
regular file with a single link.

When the pin exists, every `ctx endpoint` process:

- takes the state directory, socket and service user from it, and ignores
  `CONTEXTOS_ENDPOINT_HOME`, `CONTEXTOS_ENDPOINT_SOCKET`,
  `CONTEXTOS_ENDPOINT_SERVICE_UID`, and `HOME` for the state directory;
- trusts a socket only when root or the pinned service user owns it and its directory,
  never because the caller's own user does;
- never decides in its own process: a hook that gets no answer from the service
  refuses the call, and an executor runs nothing.

A pin that exists but cannot be trusted or read (wrong owner or mode, a link, unknown
schema or field, unreadable) refuses every call. Its absence is the unmanaged
(`individual`) endpoint, which works as before.

`CONTEXTOS_ENDPOINT_SYSTEM_CONFIG` names a stand-in pin for tests and staged
installs. It is read only when no pin exists at the platform path, so it cannot
replace or weaken a real one. Without a real pin the agent's environment already
chooses the state, so the variable gives the agent nothing it did not already have.

**Pinned hooks.** The managed hooks name the state, socket and service user inline:

```text
CONTEXTOS_ENDPOINT_HOME=/var/lib/contextos/endpoint CONTEXTOS_ENDPOINT_SOCKET=/run/contextos/endpointd.sock CONTEXTOS_ENDPOINT_SERVICE_UID=990 /usr/local/libexec/contextos/current/ctx endpoint hook claude-code --wait 21
```

`ctx endpoint install --scope managed` prints these hooks only on a pinned machine.
Unpinned managed hooks are no longer printed.

**Installation from a signed package.** A package is the `ctx` executable with a
detached Ed25519 signature (`contextos.endpoint.package-signature.v1`). The signature
binds a key id, a version and the executable's SHA-256 under a domain-separated digest
and is checked with strict verification. Install takes the trusted keys
(`--package-key KID=BASE64`) and records them in the pin. Upgrades are verified only
against the pinned keys, so a package cannot bring its own key. An organization signs
the release it has verified (`ctx endpoint system sign-package`). The project's own
release artifacts are signed with Sigstore; verifying those is a separate step, and
the endpoint does not perform it.

**Layout.** Each version lives in its own root-owned directory (`versions/<version>/ctx`),
and a `current` link selects one. The service definition and the hooks run
`current/ctx`. Install, upgrade and rollback replace that link in one rename.
`installed.json` records the current and previous versions, each version's digest, and
what install changed: whether it set `allowManagedHooksOnly` and whether it wrote the
default policy.

| | Linux | macOS |
|---|---|---|
| Pin and record | `/etc/contextos/` | `/Library/Application Support/ContextOS/` |
| State (service-owned, `0700`) | `/var/lib/contextos/endpoint` | `…/ContextOS/endpoint` |
| Socket directory (`2750`, agents' group) | `/run/contextos` (systemd `RuntimeDirectory`) | `…/ContextOS/run` |
| Versions | `/usr/local/libexec/contextos/` | `…/ContextOS/versions` |
| Service | `/etc/systemd/system/contextos-endpoint.service` | `/Library/LaunchDaemons/com.contextos.endpoint.plist` |
| Managed hooks | `/etc/claude-code/managed-settings.json` | `/Library/Application Support/ClaudeCode/managed-settings.json` |

**Lifecycle.**

- **`install`** verifies the package. On Linux it creates the service user and the
  `contextos-agents` group when they are missing; on macOS the service account must
  already exist. It adds the agent users to the group, places the version and writes
  the state directory. It writes the given policy, or the default `managed` policy for
  the agent users when the state holds none; a policy already present is kept. It then
  writes the pin, the service definition and the managed hooks (other managed settings
  are kept), optionally enrolls with Tower, starts the service and waits for it to
  report healthy.
- **`upgrade`** verifies the new package under the pinned keys, places it, switches the
  link, restarts the service and waits for it to report healthy. If it does not, the
  previous version is restored and restarted. Only the current and previous versions
  are kept. The state is not touched.
- **`rollback`** switches to the previous version after checking that its digest is
  unchanged, restarts the service and waits for health. If that fails it switches back.
- **`check`** verifies:
  - the pin, the link and the executable (root-owned, unchanged since signing);
  - the service definition (unchanged);
  - the managed hooks (present, pinned, `allowManagedHooksOnly`);
  - the state's protection and the service's health.
- **`uninstall`** stops and disables the service and removes the service definition,
  our managed hooks, the pin, the record, the versions and the socket directory. Other
  managed settings stay, and `allowManagedHooksOnly` is removed only if install set
  it. The state is kept unless `--purge` is given. The service user and group are kept.

`--root DIR` stages any of these under a directory without touching users, groups or
the service manager, for packaging and tests. `--no-start` leaves the service manager
alone on a live system.

**The trust file's marker** ([ADR 0010](0010-protected-endpoint-state.md)). When a trust
file listing approvers is written through `ctx` (`approver trust`, `policy trust`), the
`approvers.required` marker is made durable first. The review found that the marker
was created only when the trust file was first read, so deleting the trust file before
then made the state look as if approvers had never been listed. A trust file written
by hand still gets its marker only when first read; protected state is what keeps an
agent's user from deleting either.

## Consequences

- On a pinned machine the agent's environment no longer chooses the policy, the state
  or the service. The `managed` and `high_assurance` guarantees then hold against an
  agent that sets environment variables, within the limits of
  [ADR 0010](0010-protected-endpoint-state.md).
- An administrator who runs `ctx endpoint …` for another state directory on a pinned
  machine has to remove the pin. Commands for the service's state are run as the
  service's user, as before.
- `ctx endpoint install --scope managed` refuses on an unpinned machine (breaking).
- Not protected against: root, or anyone who can act as the service's user. The pin is
  read once per process. A process that started before the pin was written keeps its
  earlier view until it exits.

## Validation and what is not qualified

- Unit tests cover:
  - the pin: owner, mode, link count, symbolic link, ancestors, schema, unknown
    fields, relative paths;
  - package signatures: digest, version, key id, foreign key;
  - the layout, hook command, managed settings merge and removal, unit and property
    list rendering, and the default policy;
  - socket owners under a pin;
  - the marker written before the trust file.
- `scripts/endpoint-managed-install.sh` exercises, in a throwaway Linux container as
  root with real users:
  - install from a signed package (a mismatched one is refused), with ownership and
    modes;
  - the reviewer's two bypasses (an agent's own state directory, an agent's own
    socket), refused through the pin;
  - a pinned hook refusing without the service, and a pin others could change
    refusing everything;
  - check, a foreign-key upgrade refused, upgrade, rollback, a changed executable
    found by check;
  - uninstall keeping the state and other managed settings, reinstall keeping the
    policy, and purge.

  Without systemd it starts the service the way the unit does. Where
  `systemd-analyze` is available it also verifies the unit.
- `scripts/endpoint-managed-systemd.sh` runs in a throwaway Debian container whose
  PID 1 is systemd. It exercises:
  - install starting the unit as the service user, with the socket directory made by
    `RuntimeDirectory` for the agents' group;
  - an agent's hook decided by that service, and `check` with no skipped step;
  - upgrade restarting the unit, and automatic rollback after an upgrade to a signed
    package that never comes up healthy;
  - `rollback`, systemd restarting a killed service, and uninstall stopping and
    disabling the unit.

  A container is not a full host. Boot ordering, journald retention and distribution
  packaging were not tested.
- macOS: a staged install, check, upgrade, rollback and uninstall were run, and the
  property list passes `plutil -lint`. `launchctl bootstrap` and a LaunchDaemon running
  as a service account need an administrator and were **not run**, so macOS service
  operation is **not qualified**.
- MDM distribution is documented in
  [the managed installation guide](../integrations/endpoint-managed-install.md), and
  the commands are written to run unattended. No MDM product was tested.
