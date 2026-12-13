# Managed installation of the coding-agent endpoint

This guide is for administrators who install the ContextOS endpoint on developer
machines so that the policy, not the developer's or the agent's environment, decides
what an agent may do. The design is in
[ADR 0012](../adr/0012-managed-installation.md). The endpoint itself is described in
[the Claude Code integration](claude-code.md).

A managed installation provides:

- the endpoint service, running as its own user from systemd (Linux) or launchd
  (macOS);
- state the developer's user cannot read or change: the policy, trust anchors,
  ledger and journal;
- a root-owned **pin** that fixes the state, socket and service user for every `ctx`
  process, whatever environment the agent sets;
- Claude Code managed hooks that name all three and that a user cannot remove;
- signed upgrades, rollback to the previous version, a health check, and an uninstall
  that keeps the state.

It does not protect against root, or against anyone who can act as the service's
user.

## 1. Sign the package you distribute

The package is the `ctx` executable for the target platform. First verify the release
you downloaded (see [VERIFY_RELEASE](../VERIFY_RELEASE.md)). Then sign it with your
organization's package key, kept in your secret store, never on developer machines:

```sh
export CONTEXTOS_PACKAGE_SEED=…              # 64 hex characters, from your secret store
ctx endpoint policy key --kid acme-endpoint --seed-env CONTEXTOS_PACKAGE_SEED   # prints the public key
ctx endpoint system sign-package --package ./ctx --version 0.1.0-alpha.27 \
  --kid acme-endpoint > ctx.sig
```

The signature binds the version name, the key id and the executable's SHA-256.
Installs and upgrades refuse a package whose bytes, version or key do not match.

## 2. Prepare the service account (macOS only)

On Linux, install creates a system user `contextos-endpoint` and a group
`contextos-agents` when they are missing. On macOS, create a hidden service account
first (an MDM can do this, or a script run as root):

```sh
dscl . -create /Users/_contextos
dscl . -create /Users/_contextos UniqueID 451        # a free id below 500
dscl . -create /Users/_contextos PrimaryGroupID 451
dscl . -create /Users/_contextos UserShell /usr/bin/false
dscl . -create /Users/_contextos NFSHomeDirectory /var/empty
dscl . -create /Users/_contextos IsHidden 1
```

Then pass `--service-user _contextos` to install. The `contextos-agents` group is
created with `dseditgroup` if missing.

## 3. Install

As root:

```sh
ctx endpoint system install \
  --package ./ctx --signature ./ctx.sig \
  --package-key acme-endpoint=BASE64PUBLICKEY \
  --agent-user alice \
  [--policy ./policy.toml] [--tower https://tower.example --token-env CONTEXTOS_ENROLLMENT_TOKEN]
```

What it does, in order (each step is reported):

1. It verifies the package under the given keys and records the keys in the pin.
   Later upgrades must be signed with one of them.
2. It creates or finds the service user and the agents' group, and adds each
   `--agent-user` to the group so their agents can reach the socket.
3. It places the executable in its version directory and points `current` at it.
4. It creates the state directory, owned by the service with mode `0700`. A policy
   already there is kept. Otherwise it writes `--policy`, or a default `managed`
   policy that lists the agent users' uids.
5. It writes the pin, the systemd unit or launchd property list, and the managed hooks
   (existing managed settings are kept), then sets `allowManagedHooksOnly`.
6. If `--tower` is given, it enrolls with Tower.
7. It starts the service and waits for it to report healthy.

Developers must start a new login session to pick up their membership of the agents'
group.

## 4. Check

```sh
ctx endpoint system check
```

It fails (exit non-zero, `"healthy": false`) if any of these does not hold:

- the pin is trusted;
- `current` points at the recorded version;
- that executable is root's, not writable by others, and has its signed digest;
- the service definition is as installed;
- the managed hooks are present, pinned, and the only hooks;
- the state is protected;
- the service answers and reports healthy.

`ctx endpoint status` (run by anyone) shows `"system": {"pinned": true, …}`.

## 5. Upgrade and roll back

```sh
ctx endpoint system upgrade --package ./ctx-new --signature ./ctx-new.sig
ctx endpoint system rollback
```

An upgrade is verified under the keys pinned at install. It restarts the service and
waits for health. If the service does not come up healthy, the previous version is
restored and restarted, and the command fails with `"rolled_back_to"`.

Only the current and previous versions are kept. The policy, trust anchors, holds,
ledger and journal are not touched by an upgrade or a rollback.

## 6. Uninstall

```sh
ctx endpoint system uninstall          # keeps the state for a later reinstall
ctx endpoint system uninstall --purge  # also removes the state
```

Uninstall stops and disables the service, then removes:

- the service definition;
- the ContextOS hooks in the managed settings, keeping every other setting, and
  removing `allowManagedHooksOnly` only if install added it;
- the pin and the installed versions.

The service user and group are kept; remove them with your platform's tools. A
reinstall finds the kept state and keeps its policy.

## Distributing with an MDM

The commands are written for unattended use: they need no input and report JSON, and
their exit status is non-zero on failure. Typical setups:

- **Jamf Pro, Kandji, Intune (macOS).**
  1. Deploy the signed `ctx` and `ctx.sig` as a package payload, for example to
     `/Library/Application Support/ContextOS/incoming/`.
  2. In a post-install script (run as root), create the service account (step 2) if
     it is missing.
  3. Run `ctx endpoint system install …`, or `upgrade` when
     `/Library/Application Support/ContextOS/installed.json` exists.
  4. Add a recurring `ctx endpoint system check` as an extension attribute or a
     compliance script.
- **Linux fleet management (Ansible, Puppet, Chef, Salt, Intune for Linux).**
  1. Copy `ctx` and `ctx.sig` to the host.
  2. Run `install` once, then `upgrade` for each new signed version (idempotent per
     version: re-running an upgrade to the current version is refused, not repeated).
  3. Use `check` as the health probe.
- **Claude Code managed settings.** Install writes the managed settings file itself
  and keeps keys it does not own. If your MDM owns that file instead, deliver the
  output of `ctx endpoint install claude-code --scope managed` (which prints the
  pinned hooks on an installed machine) as part of your profile, and do not let the
  profile drop `allowManagedHooksOnly`.

## What this was tested on

- **Linux.** `scripts/endpoint-managed-install.sh` runs the whole lifecycle as root in
  a throwaway container with real users, including an agent that points its hook at
  its own state and its own socket. `scripts/endpoint-managed-systemd.sh` runs the
  service under systemd (in a container whose PID 1 is systemd): start, upgrade,
  automatic rollback after an unhealthy upgrade, restart after a crash and uninstall.
- **macOS.** A staged install (`--root`) was run, with check, upgrade, rollback and
  uninstall, and the property list passes `plutil -lint`. A LaunchDaemon under a
  service account was not run.
- **MDM.** No MDM product was tested.
