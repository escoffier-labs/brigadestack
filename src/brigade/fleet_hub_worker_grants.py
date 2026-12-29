"""Lazy v51 Hub schema for per-run worker memory grants.

Fresh v51 databases leave ``worker_memory_grants`` absent until first use.
Rust owns first-use creation in managed mode through ``schema/lazy-v51.json``
and the shared Hub writer; Python retains ``ensure_schema`` for standalone
``--engine python`` rollback, lockstep capture, and direct library/test callers.
"""

from __future__ import annotations

import sqlite3

_TABLE_SCHEMA = """
CREATE TABLE IF NOT EXISTS worker_memory_grants (
    grant_id TEXT NOT NULL PRIMARY KEY,
    state TEXT NOT NULL CHECK(state IN ('admitted', 'active', 'revoked', 'expired')),
    decision_id TEXT,
    reservation_id TEXT,
    run_id TEXT NOT NULL,
    session_id TEXT,
    seat TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    harness TEXT NOT NULL DEFAULT '',
    node_id TEXT NOT NULL,
    enrolled_at TEXT NOT NULL,
    node_generation TEXT NOT NULL,
    repo TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    deadline_ms INTEGER NOT NULL,
    grant_digest TEXT UNIQUE,
    issued_ms INTEGER,
    expires_ms INTEGER,
    ended_ms INTEGER CHECK(ended_ms IS NULL OR ended_ms > 0),
    ended_reason TEXT,
    ended_by_class TEXT CHECK(ended_by_class IS NULL OR ended_by_class IN ('node', 'admin', 'sweep')),
    CHECK(deadline_ms >= created_ms),
    CHECK(expires_ms IS NULL OR expires_ms <= deadline_ms),
    CHECK(
        (state = 'admitted' AND grant_digest IS NULL AND issued_ms IS NULL AND expires_ms IS NULL AND ended_ms IS NULL AND ended_reason IS NULL AND ended_by_class IS NULL)
        OR (state = 'active' AND grant_digest IS NOT NULL AND issued_ms IS NOT NULL AND expires_ms IS NOT NULL AND ended_ms IS NULL AND ended_reason IS NULL AND ended_by_class IS NULL)
        OR (
            state IN ('revoked', 'expired')
            AND ended_ms IS NOT NULL
            AND ended_reason IS NOT NULL
            AND ended_by_class IS NOT NULL
            AND (
                (grant_digest IS NULL AND issued_ms IS NULL AND expires_ms IS NULL)
                OR (grant_digest IS NOT NULL AND issued_ms IS NOT NULL AND expires_ms IS NOT NULL)
            )
        )
    ),
    UNIQUE (node_id, run_id, seat, attempt_id)
);
"""

_INDEX_SCHEMAS = (
    """
CREATE UNIQUE INDEX IF NOT EXISTS worker_memory_grants_decision_attempt
    ON worker_memory_grants (decision_id, attempt_id)
    WHERE decision_id IS NOT NULL
""",
    "CREATE INDEX IF NOT EXISTS worker_memory_grants_node_state ON worker_memory_grants (node_id, state, expires_ms)",
    "CREATE INDEX IF NOT EXISTS worker_memory_grants_run_node ON worker_memory_grants (run_id, node_id, state)",
    "CREATE INDEX IF NOT EXISTS worker_memory_grants_sweep ON worker_memory_grants (state, deadline_ms, expires_ms, ended_ms)",
)

_INDEX_NAMES = (
    "worker_memory_grants_decision_attempt",
    "worker_memory_grants_node_state",
    "worker_memory_grants_run_node",
    "worker_memory_grants_sweep",
)


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Optional table and indexes created on first use. Not part of hub startup schema."""
    from . import fleet_hub_schema_handoff as handoff

    if handoff.rust_ensured(
        conn,
        "worker_memory_grants",
        tables=("worker_memory_grants",),
        indexes=_INDEX_NAMES,
    ):
        return
    conn.execute(_TABLE_SCHEMA)
    for statement in _INDEX_SCHEMAS:
        conn.execute(statement)
