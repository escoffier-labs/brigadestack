---
name: brigade-brief
description: "Add a compact Brigade work brief to the OpenClaw bootstrap context"
metadata: {"openclaw":{"events":["agent:bootstrap"],"requires":{"config":["hooks.internal.entries.brigade-brief.enabled"]}}}
---

# Brigade work brief

Adds up to 40 lines from `brigade work brief` to the bootstrap context for a
Brigade-wired OpenClaw workspace.
