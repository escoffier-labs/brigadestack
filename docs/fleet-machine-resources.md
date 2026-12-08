# Fleet Hub machine resource cards

The resource panel shows four cards for one machine: reported CPU load, RAM
unavailable to allocate, disk and diagnostics. It appears in the detail pane of
each machine on the Capacity Machines tab (`/deck/capacity`), under the machine's
fields, with a one-line count of fresh, stale and unknown machines above the
list. The code lives in `src/brigade/fleet_machine_resources.py` and reads a
snapshot each node already sends to the Hub. It adds no collector, no permission
and no host command.

## Source and units

Every number comes from one row of `fleet_machine_telemetry`, which the node
telemetry publisher fills (`ops/fleet-telemetry/fleet-telemetry-publish`).
Each reading is a node-reported fraction from 0 to 1, shown as a whole percent.

| Card | Field | What it means |
| --- | --- | --- |
| Reported CPU load | `load` | CPU busy share over about one second on Linux. When sampling is unavailable, the one-minute load average divided by CPU count, capped at 1. The Hub does not store which of the two it received. |
| RAM unavailable to allocate | `memory_pressure` | `1 - MemAvailable / MemTotal`: the share of RAM not available to allocate. It is not process memory use. |
| Swap in use (RAM card note) | `swap_pressure` | Share of swap in use. The node reports it separately from RAM, so a fresh swap figure still shows when the RAM reading is absent. |
| Disk | none | No node reports disk space to the Hub, so the card always reads Unavailable. |
| Diagnostics | `observed_at`, `ttl_seconds`, `status` | Snapshot state, age, the report's own TTL and the node's status word. |

The CPU card is named "Reported CPU load" because the stored value can be either
basis: a busy share or a load average per CPU. Its note states the fallback. The
name is used in the card title, its accessibility label, and these docs. The RAM card prints the figure as "63%
unavailable", and a missing reading prints "No reading" instead of a percentage.
A load average and a memory-pressure fraction are not usage figures, and the
panel does not label them as usage. The Hub's own disk sampler measures the Hub
host, not a node, so it is not shown here.

## Time reference and states

Age is the Hub clock at read time minus the node-reported `observed_at`.

- **Fresh**: age is under the snapshot's own `ttl_seconds`. A node clock up to 300
  seconds ahead of the Hub counts as age zero. The diagnostics card's "Fresh" means
  only that the snapshot is recent. It does not verify the collector or any single
  reading.
- **Stale**: age has reached `ttl_seconds`. The numbers are withheld and the card
  says how long ago the node last reported.
- **Unknown**: no row, an unreadable or timezone-free timestamp, a timestamp more
  than 300 seconds ahead of the Hub, or a TTL outside 1 to 86400 seconds.

A stale or unknown machine never shows 0% or a healthy value. On the Capacity
page the panel also follows the page's own verdict: a machine the page marks
stale or offline has its snapshot withheld even when the report's TTL has not
run out, and a machine with no telemetry record reads unknown. Inside a fresh
snapshot, a field the node did not send reads "not reported", and a value that is
not a number from 0 to 1 (a boolean, NaN, a string, out of range) reads "invalid
value ignored". A missing RAM reading reads "No reading" and leaves the swap figure
visible; a stale snapshot withholds every figure, swap included.

### A reported CPU 0

The publisher reports a load of 0 both for an idle machine and when it cannot read
the load average at all (`_load` returns 0.0 on that error). The Hub stores only
`load`, so a stored 0 cannot be told apart from a measured one. The Capacity list,
the selected machine's "Reported CPU load" row and the resource card each keep the 0
and print exactly "0% · may be idle or unavailable". None of the three draws a
meter, so nothing implies a confirmed measurement. Any other reading keeps its plain
percentage and its meter. Telling the two apart needs a new publisher signal, which
is outside this panel.

Placement can apply a stricter policy TTL than the report's own. A fresh card does
not prove that placement still trusts the machine.

## Scope and privacy

The loader takes the node IDs the page is showing and runs one read-only `SELECT`
over those IDs, at most 200 of them in sorted order. A node with no row reads as
unknown. A Hub database that predates the telemetry columns reads as all
unknown. Other database errors propagate to the caller's existing handling.

The panel renders only the percentages, the snapshot age and TTL, and the node
status when it is one of `available`, `busy`, `draining`, `unavailable` or
`unknown`. It never reads or shows the machine name, running session or run IDs,
claims, seats, credential state, Center URL or any host path.

## Integration

`fleet_deck_pages_http.load_extras` calls `load_resources` once for the
`/deck/capacity` page only, with the station IDs the Deck shows, so a request reads
one bounded set of rows. Only the resource panel's own read is limited to that
route: other Deck pages still build their machine projection from telemetry, as
before. For `/deck/capacity` the handler also holds one read snapshot across
`build_view` (the machine projection and its CPU figure) and the resource rows, and
passes the request's single timestamp to the routing projection (`build_view`'s
`projection_now`, then `control_plane_status(now=...)`), so the list, the detail row
and the cards judge freshness at one instant. A report 299 seconds old against a
300 second TTL reads current in all three even if the wall clock has moved on, and a
report at exactly 300 seconds or older is withheld in all three. A writer that
commits between the two reads cannot make them disagree: the response shows the state
before the commit, and the next response shows the commit. Callers that pass no
clock, including the status API and every other Deck page, keep the wall clock and
the semantics they had. The result rides on
`AdminExtras.machine_resources` into `render_capacity(resources=...)`. `None` there
means the page never loaded readings and the panel is omitted. A loaded mapping that lacks a node means that node has no
snapshot, which reads as unknown. `fleet_admin_pages.render_capacity` aligns each
reading with the page's status through `reconcile`, renders `render_panel` per
machine and the `summarize`/`render_summary` counts for the machines shown, and
`PANEL_CSS` carries the styles. The panel uses the existing Deck theme variables.
