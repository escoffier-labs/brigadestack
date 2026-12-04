# Route as an outcome cohort axis

Does an artifact verify more often on runs that followed a composed route? Phase 1 records enough information to compare cohorts in `brigade outcome explain`. Route shape groups similar runs. Including the entire stage sequence would split many cohorts into single observations. Runs without a route provide a comparison group. A difference in pass rates can also reflect which tasks received routes.

The capture, fingerprint and breakdown implementations live in [outcome_cmd.py](../../src/brigade/outcome_cmd.py). The [outcome command tests](../../tests/test_outcome_cmd.py) exercise capture with and without a route and the fingerprint's stability.

## Open decisions

Phase 2 proposes `outcome rank --by-route`. Report routed and unrouted sample sizes with their scores. Only subdivide by route shape when a cohort has enough observations to support the comparison. Keep route association separate from the evidence used to promote or demote an artifact.

If the observed difference warrants the cost, Phase 3 would run the same task with and without routing in disposable workspaces. Sample eligible tasks deterministically and retain both exit codes. A paired run costs a second execution and requires a task that can safely be repeated. See the [capability cohort design](context-blind-spot.md) for the related attribution proposal.
