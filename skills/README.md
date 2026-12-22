# Agent skills

Skills that teach coding agents to work with ContextOS. Each directory is a skill in
the open `SKILL.md` format: instructions, references and scripts an agent loads when
the task matches its description.

| Skill | For |
| --- | --- |
| [contextos-guard](contextos-guard/SKILL.md) | guarding a coding agent on your own machine: preview what would have been blocked, set up, explain refusals, tune the policy |
| [contextos-pack-authoring](contextos-pack-authoring/SKILL.md) | writing, changing and reviewing Context Packs, checked with `ctx validate`, `ctx test`, `ctx plan` and `ctx gate` |

In Claude Code, install both as a plugin:

```text
/plugin marketplace add contextosai/ContextOS
/plugin install contextos@contextos
```

For other agents, or to follow a checkout, copy or link its directory where your agent looks for skills, for example
`.claude/skills/` in your project (or `~/.claude/skills/`) for Claude Code, or
`.agents/skills/` for agents that read that location:

```sh
mkdir -p .claude/skills
ln -s "$(pwd)/skills/contextos-guard" .claude/skills/contextos-guard
```

The scripts need `ctx` on `PATH`, in `$CTX` or `$CONTEXTOS_BIN`, in a release
archive's `bin/`, or built in this checkout (`cargo build -p ctx`). `contextos-guard` can also
download a pinned, checksummed release. `examples/support-refund/check_packs.sh` and
`examples/coding-agent/skill_check.py` run the scripts in the pre-commit gate, so the
commands a skill teaches stay working.
