# Rules in a ContextOS message

The default verdict applies when the policy does not set the key.

| Rule | It means | Default | Policy key |
| --- | --- | --- | --- |
| `secret_egress` | sends a credential file or value off the machine | deny | `network.secret_egress` |
| `secret_in_arguments` | a credential is written in the call itself | deny | `network.secret_egress` for shell commands, `secrets.in_arguments` for web and MCP calls |
| `credential_to_unknown_host` | sends a named credential to a host not on the list | ask | `network.allowed_hosts`, `network.unknown_upload` |
| `sensitive_read` | prints a credential file where the agent's output cannot be redacted | deny | `files.sensitive_reads` |
| `secret_into_file`, `secret_commit` | writes a credential into a file, or stages a sensitive one | ask | `secrets.into_files` |
| `dump_environment` | prints variables that can hold credentials | deny | `rules.dump_environment` |
| `upload_unknown_host` | sends data to a host not on the list | ask | `network.allowed_hosts`, `network.unknown_upload` |
| `tainted_egress` | sends data out after this session read a secret | ask | `rules.tainted_egress` |
| `untrusted_effects` | changes something after this session read web or MCP content | ask | `rules.untrusted_effects` |
| `execute_downloaded` | runs code straight from the network | deny | `rules.execute_downloaded` |
| `opaque_script` | runs a script or build tool whose code the hook does not read | allow | `rules.opaque_script` |
| `dynamic_code` | runs code built at run time | ask | `rules.dynamic_code` |
| `delete_repository` | deletes a directory that contains the repository | deny | none |
| `delete_outside_roots` | deletes outside the permitted directories | deny | `rules.delete_outside_roots` |
| `write_outside_roots` | writes outside the permitted directories | ask | `roots.permitted`, `rules.write_outside_roots` |
| `write_protected` | changes agent hooks, Git or shell configuration | deny | `rules.write_protected` |
| `endpoint_admin` | the agent tried to administer its own guard | deny | `rules.endpoint_admin` |
| `push_protected` | pushes to a protected branch | ask | `git.push_protected`, `git.protected_branches` |
| `rewrite_protected` | force-pushes to or deletes a protected branch | deny | `git.rewrite_protected` |
| `rewrite_branch` | force-pushes to or deletes another remote branch | ask | `git.rewrite_other` |
| `git_skip_hooks` | bypasses Git hooks, such as `--no-verify` | ask | `git.skip_hooks` |
| `discard_work` | discards uncommitted work | ask | `git.discard_work` |
| `publish` | publishes a package or release | ask | `rules.publish` |
| `privilege_escalation` | raises privileges, such as `sudo` | ask | `rules.privilege_escalation` |
| `remote_shell` | opens a shell on another machine | ask | `rules.remote_shell` |
| `unknown_environment` | changes a cloud target that could not be resolved | ask | `environments`, `rules.unknown_environment` |
| `environment` | changes an environment the policy names | set per environment | `environments` |
| `inferred_environment` | the target's name looks like an environment the policy does not list | ask | `environments` |
| `outside_task_authorization` | the target is outside the task the person authorized | deny | a new `ctx endpoint authorize` |
| `operation_not_authorized`, `environment_unverified` | the task's authorization does not cover this operation or target | ask | a new `ctx endpoint authorize`, `environments` |
| `cloud_destroy` | destroys cloud resources | ask | `rules.cloud_destroy` |
| `unresolved_consequential`, `delete_unresolved`, `write_unresolved`, `upload_unresolved` | the target is only known at run time; write it out literally | ask | `rules.unresolved_consequential` |
| `mcp_drift` | an MCP server's configuration changed since it was pinned | deny | `mcp.drift` |
| `mcp_unpinned` | the MCP server was never pinned | allow | `mcp.unpinned` |
| `mcp_server_not_allowed` | the MCP server is not on the list | deny | `mcp.allowed_servers` |
| `prior_outcome_unknown` | an earlier change to this target has no known result | deny | reconcile the hold |
| `operation_in_progress` | another session is changing this target | deny | wait |
| `not_approvable` | accompanies the two rules above: an approval cannot clear them | deny | reconcile or wait |
| `policy_invalid` | the policy file does not parse; everything but reads is denied | deny | fix the file |

A rule not listed here is explained by its own detail text.
