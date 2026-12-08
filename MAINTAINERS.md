# Maintainers

Brigade is maintained by Solomon Neas under the Escoffier Labs GitHub organization.

## Current maintainer

- Solomon Neas
  - GitHub: [@solomonneas](https://github.com/solomonneas)
  - Project email: [me@solomonneas.dev](mailto:me@solomonneas.dev) <!-- content-guard: allow pii/email -->

## Maintainer responsibilities

Maintainers are responsible for:

- reviewing issues and pull requests
- keeping releases, tags, and PyPI packaging healthy
- enforcing the Code of Conduct
- triaging security reports through the private disclosure process
- keeping autonomous agent work within operator-defined scopes and gates, with inspectable receipts, journals, and evidence-based handoffs

## Project status

Brigade is early-stage open-source infrastructure. The repository is public, MIT licensed, and actively maintained. The current maintainer uses Brigade on real local agent workspaces and treats outside issues, install reports, and reproducible failures as the primary feature queue.

## Welcoming new contributors

When a first-time contributor's pull request merges to `main`:

1. Post one welcome comment on the merged pull request. Name one specific thing their change does, link the [open good first issues](https://github.com/escoffier-labs/brigadestack/issues?q=is%3Aissue%20is%3Aopen%20label%3Areserved-for-contributors%20label%3A%22good%20first%20issue%22), and add at most one line saying a star helps other people find the project if it is useful to them. Wait for the merge before posting it. A returning contributor gets a short, specific thanks and no star line.
2. Add their square to the `## Contributors` section of `README.md`. Copy the form of an existing line and append it in merge order. People credited only through a `Co-authored-by` trailer count. Bots and agent accounts do not.

Several squares can share one small README pull request, but nobody waits more than a week for theirs.

Build the list from the history on `main`. The GitHub contributors page lists only commits whose email maps to a GitHub account, so it misses co-authors and anyone who committed with another email. List every author and every co-author, then remove bots, agents and maintainers by hand. One person can appear under several names or emails, so match entries to a GitHub login before counting them:

```bash
git fetch origin main
git log origin/main --format='%an <%ae>' | sort -u
git log origin/main --format='%(trailers:key=Co-authored-by,valueonly,separator=%x0a)' | sed '/^$/d' | sort -u
```

Read the full output. Do not cut it with `head`: the first time this list was built, a truncated co-author scan missed a contributor.

## Open-source program use

Credits, hosted services, or sponsored accounts granted to Brigade should be used only for the public open-source project: documentation, CI, release automation, dependency and security scanning, public community support, and reproducible maintainer workflows. They should not be used for unrelated private consulting, personal projects, or closed commercial work.
