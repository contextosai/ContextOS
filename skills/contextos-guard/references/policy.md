# Writing an endpoint policy

The policy is TOML at `~/.contextos/endpoint/policy.toml`. Every key has a default, so
include only what differs. An unknown key or value makes the policy invalid, and an
invalid policy denies everything but reads: always run `guard.py preview --policy`
on a draft before handing it over.

Verdicts are `"allow"`, `"ask"` and `"deny"`.

## A starting point

```toml
id = "my-laptop"
mode = "enforce"            # "shadow" records decisions and blocks nothing

[git]
protected_branches = ["main", "master", "release/*"]

[network]
# This list replaces the default one, so keep the hosts already in use.
allowed_hosts = ["github.com", "*.github.com", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "crates.io", "*.crates.io", "localhost", "127.0.0.1"]

[[environments]]
name = "production"
kube_contexts = ["prod-*"]
aws_profiles = ["prod"]
terraform_workspaces = ["prod"]
gcp_projects = ["acme-prod"]
verdict = "ask"             # "deny" if no agent should ever change production

[[environments]]
name = "staging"
kube_contexts = ["staging-*"]
verdict = "allow"
```

Names are globs. Use the person's real names; the ones above are placeholders. An
environment without an entry is unknown to the policy, not safe.

## Common changes

| The person wants | Change |
| --- | --- |
| uploads to one more host | add it to `[network] allowed_hosts` |
| to stop reads of credential files, not only redact them | `[files] sensitive_reads = "deny"` |
| a file treated as a credential | add its glob to `[files] sensitive` |
| an environment variable's value treated as a secret | add its name to `[secrets] named_env` |
| pushes to `main` refused, not asked | `[git] push_protected = "deny"` |
| no prompt for ordinary pushes to `main` | `[git] push_protected = "allow"`; force-pushes stay denied, but unreviewed commits reach `main` unasked |
| writes to one directory outside the repository | add it to `[roots] permitted`, keeping `"{repo}"`, `"{cwd}"` and `"{tmp}"` |
| only named MCP servers | `[mcp] allowed_servers = ["github"]` |

Every key is shown in the
[annotated policy](https://github.com/contextosai/ContextOS/blob/main/examples/coding-agent/policy.toml).
