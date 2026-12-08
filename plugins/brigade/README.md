# Brigade plugin

Brigade memory for Claude Code and Codex. See [docs/agent-plugin.md](../../docs/agent-plugin.md) for install steps, the tool list, and the loopback HTTP mode for MCP gateways.

The MCP server runs `npx -y brigadestack@<version> memory serve-mcp --stdio`. If you already installed the CLI with pipx, you can change `command` to `brigade` and drop the first two arguments.

`skills/brigade-work/SKILL.md` is generated. Edit `src/brigade/templates/skills/brigade-work/SKILL.md` and run `scripts/sync_plugin_skills.py --write`.

## OpenClaw session brief

With OpenClaw 2026.11.10, install the bundle from the repository root and opt in
to its `agent:bootstrap` hook. The OpenClaw process needs `brigade` on its
`PATH`, and the agent workspace needs a regular `.brigade/config.json` under a
non-symlinked `.brigade/` directory. The hook adds up to 40 lines of the work
brief only for private, explicitly scoped direct sessions when OpenClaw
retains root `MEMORY.md` in the agent's primary workspace. Set the primary
workspace to an explicit absolute path with no symlink components. Separate
execution projects, workspaces without retained root memory, and shared main,
group, channel, cron, subagent, or unknown sessions receive no brief.

```sh
openclaw plugins install ./plugins/brigade --force --accept-capabilities
openclaw config set hooks.internal.entries.brigade-brief.enabled true
openclaw hooks info brigade-brief --json
```

If `hooks.internal.enabled` is explicitly `false`, enable it first. OpenClaw
can switch from loading all eligible hooks to loading the named entries when
you add the first entry. List any other hooks you want to keep in
`hooks.internal.entries` as well.

Remove the opt-in with
`openclaw config unset hooks.internal.entries.brigade-brief`. To remove the
entire Brigade bundle, run `openclaw plugins uninstall brigade --force`.
