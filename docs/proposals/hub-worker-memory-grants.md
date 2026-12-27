# Proposal: Per-Run Hub Worker Memory Grant Lifecycle

Status: Draft design proposal (unblocks future implementation after #3224 was closed as superseded)
Issue: [#2615](https://github.com/escoffier-labs/brigadestack/issues/2615) (parent epic: #2591)
Supersedes: PR #3224 (`feat/2615-per-run-hub-grant`, closed 2026-12-24)
Baseline: `main` at `e22b72de`

## 1. Summary

Dispatched workers should receive a short-lived, per-attempt Hub bearer token
(`brw.<43-char-base64url>`) down-scoped from the host node credential so they
can execute read-only memory lookups (`search` and `card`) for a single admitted
repository without gaining write rights or the ability to record retrieval
`search`/`use` history. Enforcement lives on the Hub, never on the client.

PR #3224 proved several sound security primitives (digest-only 256-bit tokens,
single-disclosure issuance, monotonic policy-revision fencing, server-side
repository scoping), but it was parked pending a lifecycle design and later
closed because it bypassed the shared Hub writer/arbiter protocol, coupled to
Python surfaces deleted in #3646 (`fleet_t3_transport.SourceTransport` and
`run_resume.py`), serialized all concurrent attempts per run, overloaded
`ended_ms` with a negative sign bit, and hard-coded Linux-only `tmpfs` delivery.

This proposal defines the complete grant lifecycle, authority model, shared
writer/reader concurrency boundaries, additive v51 schema contract,
cross-platform delivery plan, test strategy, rollout controls, security
checklist, maintainer decision gates, and a five-PR implementation sequence.

## 2. Background and Evaluation of PR #3224

### 2.1 Issue #2615 Acceptance Criteria

1. A dispatched worker's token cannot record retrieval `search` or `use` events.
2. The interactive harness retains its existing retrieval-event capability.
3. Token scope is enforced on the Hub, not by the client.

### 2.2 What to Retain from PR #3224

- **Opaque 32-byte random bearer (`brw.` prefix)** generated via
  `engines/hub/src/platform.rs` (`random_bytes`: `/dev/urandom` on Unix,
  `BCryptGenRandom` on Windows), stored only as a lowercase SHA-256 hex digest,
  and compared in constant time (`subtle::ConstantTimeEq`).
- **Single-disclosure issuance**: the raw bearer is returned once on issuance
  and never stored, logged, or journaled on either Hub or supervisor.
- **Strict server-side confinement**:
  - `engines/hub/src/main.rs` runs a pre-route `Authorization` header guard at
    the top of `handle_inner` (after the existing `GET`/`POST` `?token=` `401`
    check at `main.rs:907-925`, before early-return routes `/health`,
    `/metrics`, and `/ready` at `main.rs:927-1029`). The guard inspects every
    `Authorization` header via `req.headers().get_all("authorization")` (and
    rejects duplicate `Authorization` headers), matches the `Bearer` scheme
    ASCII case-insensitively per RFC 6750 with whitespace trimming (unlike
    `memory_route.rs:117`'s case-sensitive `Bearer ` check) so `bearer brw.*`
    or a duplicate header cannot bypass it, and refuses `brw.*` tokens with
    `403 {"code": "worker_memory_refused"}` on every non-`/memory` path and on
    `/memory` whenever `app.memory` is `None` or `--worker-grants=off`.
    Non-`GET`/`POST` requests carrying `?token=brw.*` bypass `:907` and still
    fail closed at downstream auth (and never authenticate a `brw.*` token).
  - `/memory` allows only `search` and `card`, validates a closed parameter
    allowlist, forces the scope to `repo:<admitted_repo>`, and re-validates
    every returned card/match scope before replying.
- **Monotonic policy-revision fencing**: a grant remains live only if every
  policy revision from admission (`policy_version`) through
  `fleet_policy_meta.current_revision` exists without gaps and delegates the
  repository to the node under
  `memory.local_worker_reads.<node_id>.repositories`. Temporarily removing and
  re-adding a repository permanently invalidates prior grants. Both
  `engines/hub/src/policy_doc.rs` and `src/brigade/fleet_policy.py` must be
  extended to accept `memory.local_worker_reads` under their closed `memory`
  allowlists (see Section 9).
- **Node generation and verifier fencing**: token rotation
  (`nodes.token_sha256`), re-enrollment (`nodes.created_at`), node revocation
  (`nodes.revoked_at`), or verifier-flag mismatch (`verifier::check`)
  immediately invalidates active grants.
- **Hard TTL cap**: `min(deadline_ms, issued_ms + 3_600_000)` (1 hour max).
- **Worker environment scrubbing**: supervisor strips `BRIGADE_FLEET_*`,
  `BRIGADE_MEMORY_*`, and `BRIGADE_MESSAGES_*` from the child process
  environment (matching `src/brigade/dot/process.py`) so the worker cannot
  inherit node, replica-principal, verify-eval, or admin credentials.

### 2.3 What Must Change from PR #3224

| Area | PR #3224 Behavior | Problem on Current `main` (`e22b72de`) | Required Change |
| --- | --- | --- | --- |
| Hub SQLite locking | `worker_grant.rs` opened a raw `SQLITE_OPEN_READ_WRITE` connection in `spawn_blocking`, took `BEGIN IMMEDIATE`, and held it across a 2 s `memory.db` read. | Violates D23/S4a (`engines/hub/src/writer/mod.rs`, `arbiter.rs`, `memory/writer.rs`): bypasses `Writer` group commit and `Arbiter` metering, and stalls heartbeats/claims/writes during worker reads. | Route all grant mutations through the shared Hub `Writer` (`writer::Command`); execute worker reads on `memory`, `lookups`, and `hub` `ReaderPool`s with pre/post liveness checks and zero Hub write locks. |
| Transport coupling | Bound to `fleet_t3_transport.SourceTransport` and `run_resume.py`. | Both modules were removed in #3646 (`96f140e7`); `run_transport.dispatch(remote_transport=...)` has no supplier on `main`. | Bind directly to `src/brigade/run_transport.py` local direct-worker dispatch (and future Rust transport successor). |
| State encoding | `ended_ms` sign bit (`< 0` = admin/trusted recovery proof, `> 0` = node cleanup); no `state` column or expiry sweep. | Fragile, opaque to operators, no bounded cleanup of stale rows. | Explicit `state`, `ended_reason`, and `ended_by_class` columns; positive `ended_ms`; bounded `maintenance::Sweep` retention. |
| Concurrency per run | `prebind` rejected any second active admission for `(run_id, node_id)`; supervisor locked `run_dir` globally. | Breaks parallel worker waves in `brigade run` and `run_batch`. | Key grants by `(node_id, run_id, seat, attempt_id)` with per-node and per-run active caps. |
| Read counts & audit | Bypassed `Store::search`/`Store::read` (implicitly skipping `retrieval_history` and `read_counts`); audited via `eprintln!`. | Implicit behavior is fragile; unstructured `eprintln!` lacks `/metrics` visibility. | Explicitly exclude `Credential::Worker` from `retrieval_history` and `read_counts`; emit structured telemetry counters and hashed audit logs. |
| Schema placement | Eager table in `fleet_hub_schema_repair.py` + `required.json` + `storage-parity-golden.json`. | Forces table creation on hubs that never enable worker grants and increases lockstep churn. | Register `worker_memory_grants` as a `lazy-v51.json` family created on first use via the shared writer (see Section 6). |
| Platform portability | Hard-failed on non-Linux (`sys.platform != "linux"`); grant tests were Linux-only. | Leaves macOS/Windows without a defined path and hid platform-independent contract tests from Windows CI. | Split platform-independent grant contract tests from OS delivery tests; define Tier 1 (Linux) and Tier 2 (macOS/Windows or pipe) delivery roadmap. |

## 3. Grant Lifecycle and State Machine

### 3.1 States

Every grant row in `worker_memory_grants` occupies exactly one state:

| State | Meaning | Has `grant_digest`? | Serves `/memory`? | Terminal? |
| --- | --- | --- | --- | --- |
| `admitted` | Attempt pre-bound to node, repo, policy revision, and deadline; bearer not yet minted. | No (`NULL`) | No | No |
| `active` | Bearer minted and single-disclosed; eligible for `search` and `card` while live predicates hold. | Yes | Yes (if live) | No |
| `revoked` | Explicitly invalidated by node supervisor, admin, or failed-attempt cleanup. | Maybe | No | Yes |
| `expired` | Logical deadline (`deadline_ms` if unissued, `expires_ms` if active) passed and materialized by sweep or lazy transition. | Maybe | No | Yes |

Logical expiry is enforced immediately on every admission, issuance, and read
check (`now_ms >= deadline_ms` or `now_ms >= expires_ms`), independent of when
the background sweep transitions `state` to `expired`.

### 3.2 State Transitions

```mermaid
stateDiagram-v2
    [*] --> admitted : worker_grant_admit (node)
    admitted --> active : worker_grant_issue (node, single-disclosure CAS)
    admitted --> revoked : worker_grant_revoke (node or admin)
    admitted --> expired : now_ms >= deadline_ms (sweep / check)
    active --> revoked : worker_grant_revoke (node or admin)
    active --> expired : now_ms >= expires_ms or deadline_ms (sweep / check)
    revoked --> [*] : retention purge (> 7d)
    expired --> [*] : retention purge (> 7d)
```

### 3.3 Binding Tuple (Immutable at Admission)

Once inserted in `admitted`, the following identity and authority fields are
immutable:

- `grant_id`: Hub-minted opaque identifier (`wmg-<time-ordered-id>`).
- `node_id`: Enrolled node identifier from authenticated `Credential::Node`.
- `enrolled_at`: `nodes.created_at` at admission time (fences node
  re-enrollment).
- `node_generation`: `nodes.token_sha256` at admission time (fences node token
  rotation).
- `repo`: Exact case-sensitive `memory.db` repository scope identity (matching
  `memory_cards.scope = "repo:<repo>"`, which `memory/mod.rs:2412` queries with
  exact binary equality), validated with `ids::valid_scope(&format!("repo:{repo}"))`.
  Policy delegation lookups compare `normalize_repository_key(repo)` against
  the node's `memory.local_worker_reads.<node_id>.repositories` list so
  casefolding / `.git` normalization never causes `memory.db` scope misses.
- `policy_version`: `fleet_policy_meta.current_revision` at admission time.
- `run_id`, `seat`, `attempt_id`: Run and attempt identity
  (`attempt_id` formatted as `<seat>:<positive-integer>`).
- `session_id`: Optional session binding (`NULL` if not bound to an interactive
  or fleet session).
- `harness`: Optional harness label (`codex`, `claude`, `grok`, `hermes`,
  `""` when unspecified) for audit and diagnostics; never grants extra rights.
- `decision_id`, `reservation_id`: Optional link to `fleet_route_decisions` and
  `fleet_reservations` when dispatched through fleet routing (see Open Question
  1).
- `deadline_ms`: Upper bound on grant validity (reservation expiry if bound,
  otherwise `created_ms + requested_ttl_ms`, clamped to
  `<= created_ms + 3_600_000`). Because `fleet_reservations.expires_at` is an
  ISO-8601 `TEXT` timestamp (`engines/hub/schema/fresh-v51.sql`), admission
  must parse it strictly as UTC (requiring an explicit `Z` or numeric UTC
  offset) and fail closed (`403 worker_memory_refused`) if it is malformed or
  already expired.

### 3.4 Issuance, Consumption, and Rotation Semantics

- **Issuance (`worker_grant_issue`)**:
  - Atomic compare-and-swap on `state = 'admitted' AND grant_digest IS NULL`.
  - Sets `state = 'active'`, `grant_digest = sha256(bearer)`,
    `issued_ms = now_ms`, and `expires_ms = min(deadline_ms, now_ms + 3_600_000)`.
  - Returns HTTP `201` with `{"status": "issued", "grant_id": ..., "expires_ms": ..., "bearer": "brw...."}`.
  - If the row is already `active` (idempotent retry after network loss), the
    Hub **never re-discloses `bearer`**; it returns HTTP `200` with
    `{"status": "already_issued", "grant_id": ..., "expires_ms": ...}`. The
    supervisor must treat a lost bearer on retry as a failed launch, revoke the
    grant, and allocate a fresh attempt.
- **Consumption**:
  - Worker grants are **multi-read within TTL** by default (a coding worker
    typically executes several `search` and `card` calls during one attempt).
  - Normal completion ends the grant via `worker_grant_revoke` with
    `ended_reason = 'attempt_completed'`.
  - Rate/abuse containment uses per-request 2 s SQLite progress handlers and
    existing HTTP/reader-pool admission queues rather than single-use tokens.
- **Rotation**:
  - **No in-place token rotation in v1.** Grants are short-lived (<= 1 hour)
    and bound 1:1 to a single dispatch attempt. If a node's own token rotates,
    all active worker grants under the old `node_generation` fail closed
    immediately; the supervisor revokes/closes the attempt and dispatches a new
    attempt under the new node credential.

### 3.5 Failed, Abandoned, and Crashed Runs

Every supervisor-side transition is journaled in the run's existing append-only
run journal (`run.worker-memory.grant` event, never containing the bearer):

1. `opened`: records `hub`, `node_id`, `enrolled_at`, `seat`, `attempt`.
2. `admitted`: records `grant_id`, optional `decision_id`.
3. `staging`: records OS delivery handle/name (never the token bytes).
4. `spawning`: recorded immediately before child process spawn.
5. `stopped`: recorded only after child process exit is confirmed (reaped).
6. `hub-ended`: records `ended_ms` and `ended_reason` returned by Hub
   `worker_grant_revoke`.
7. `local-removed`: recorded after local delivery artifact is deleted/closed.
8. `closed`: terminal marker for `(seat, attempt)`.

Recovery rules on supervisor restart or before launching a new attempt for the
same `(seat, attempt)`:

- If `spawning` is recorded without `stopped`, the supervisor refuses to reuse
  the slot until the previous child process is confirmed dead/reaped.
- If `admitted` (or `opened` with a `decision_id`) exists without `hub-ended`,
  the supervisor calls `worker_grant_revoke` (idempotent; returns `200` with
  `ended_ms` and `ended_reason` whether transitioning now or already terminal).
- If the node token rotated between crash and recovery, the new node credential
  cannot revoke a live grant minted by an older generation unless the Hub has
  already invalidated it (by `admin`, `sweep`, or generation mismatch):
  - When `nodes.token_sha256 != grant.node_generation`, the grant is already
    unusable on `/memory`. A same-`node_id`, same-`enrolled_at` live node
    calling `worker_grant_revoke` on an orphaned prior-generation grant may
    transition it to `revoked` with `ended_reason = 'node_generation_rotated'`
    and `ended_by_class = 'node'`.
  - If `enrolled_at` changed (full re-enrollment), only `Credential::Admin` or
    TTL `sweep` marks it terminal; the new enrollment may query
    `worker_grant_status` to confirm `state IN ('revoked', 'expired')` before
    closing local recovery.
- `local-removed` always runs in a `finally` block even if Hub revocation fails,
  so bearer files are never left behind on disk/tmpfs.

### 3.6 Background Cleanup (`maintenance::Sweep`)

Add a bounded sweep variant (`Sweep::WorkerGrants`) to
`engines/hub/src/maintenance/mod.rs` (`400-403`) and wire it into
`HubSweeps::schedule` (`engines/hub/src/main.rs:2386-2412`) via `Writer::sweeps`
(`engines/hub/src/writer/mod.rs`, `durable: false`, 250 ms budget, `<= 256`
rows per tick):

- Register the `WorkerGrants` sweep command in `main.rs` whenever
  `native("memory")` is enabled and `--worker-grants != off`, **independently**
  of `if native("messages")` (`main.rs:2160-2179`).
- Give `Sweep::WorkerGrants` its own cadence field on `HubSweeps`
  (`main.rs:2381-2385`, e.g., `last_worker_grants: Mutex<Option<Instant>>` at a
  60 s interval) rather than sharing `last` with `Sweep::HubRetention` or
  running on every 1 s tick of `maintenance/mod.rs:398-409`.
- Pause `Sweep::WorkerGrants` when `brigade_hub::schema::audit::enabled()` is
  true (matching `Sweep::HubRetention`), so read-only audit mode does not
  mutate overdue rows.

1. Transition expired rows (`state IN ('admitted', 'active')` where
   `deadline_ms <= now_ms` or (`expires_ms IS NOT NULL AND expires_ms <= now_ms`))
   to `state = 'expired'`, `ended_ms = now_ms`, `ended_reason = 'ttl_expired'`
   (or `'unissued_expired'`), `ended_by_class = 'sweep'`.
2. Purge terminal tombstones (`state IN ('revoked', 'expired')` and
   `ended_ms <= now_ms - RETENTION_MS`, default `RETENTION_MS = 7 days`) in
   chunks of at most 256 rows.

## 4. Authority and Authentication

### 4.1 Principal Capabilities Matrix

| Action / Route | `Admin` | `Node` (delegated) | `Principal` (message/agent) | `Worker` (`brw.*`) |
| --- | --- | --- | --- | --- |
| Non-`/memory` routes (`/health`, `/ready`, `/metrics`, `/policy`, `/messages`, `/claims`, `/events`, `/worklore`) | Existing | Existing | Existing | **403 `worker_memory_refused`** (case-insensitive RFC 6750 pre-route guard before `/health`; `GET`/`POST` `?token=brw.*` already `401`) |
| `POST /memory` `worker_grant_admit` | Refused (node-only) | Allowed (own `node_id`, delegated `repo`) | Refused | Refused |
| `POST /memory` `worker_grant_issue` | Refused (node-only) | Allowed (same `node_id`, `enrolled_at`, `node_generation`) | Refused | Refused |
| `POST /memory` `worker_grant_revoke` | Allowed (any grant, or bulk by `node_id`/`run_id`) | Allowed (own `node_id`) | Refused | Refused |
| `POST /memory` `worker_grant_status` | Allowed (any grant) | Allowed (own `node_id`) | Refused | Refused |
| `POST /memory` `search` | Existing | Existing (records `retrieval_history` if interactive) | Existing | **Allowed** (forced `scopes: ["repo:<repo>"]`, no `retrieval_history`, no `read_counts`) |
| `POST /memory` `card` | Existing | Existing | Existing | **Allowed** (forced `scope: "repo:<repo>"`, no `read_counts`) |
| `POST /memory` `retrieval_use`, `put`, `retire`, `handoff`, `propose`, `decide`, `evidence.attach`, `grant`, `log`, `status`, `read_stats`, `retrieval_judgments` | Existing | Existing | Existing | **403 `worker_memory_refused`** |

### 4.2 Relationship to `auth::Credential`

Extend `engines/hub/src/memory/auth.rs`:

```rust
pub enum Credential {
    Admin,
    Node { id: String, digest: String },
    Principal { id: String, digest: String },
    Worker {
        grant_id: String,
        node_id: String,
        repo: String,
        digest: String,
    },
}
```

Key invariants:

- `auth::still_valid` always rejects `Credential::Worker` (workers never enter
  the memory write path).
- `auth::has_right` returns `false` for `Credential::Worker` on every right
  except when explicitly evaluated inside the dedicated worker read handler
  against the delegating `Credential::Node` for `("read", "repo:<repo>")`.
- `attestation::identity` and `verifier::check` never treat a worker as a
  standalone principal; the worker read handler explicitly runs
  `verifier::check` on the delegating `Credential::Node` so flagging a node as
  a verifier immediately blocks its workers.
- `retrieval_history::credential` matches only `Credential::Node`, guaranteeing
  at the type level that `Credential::Worker` can never record `search` or `use`
  history events.

### 4.3 Token Format and Signing Trade-Off (Opaque Bearer vs Ed25519)

| Criterion | Option A: Hub-Stateful Opaque Bearer (`brw.<43-char-base64url>`) **[Recommended]** | Option B: Ed25519-Signed Capability Token (JWT / Macaroon) |
| --- | --- | --- |
| Revocation latency | Immediate on next request (DB lookup). | Still requires Hub revocation list / DB check on every request. |
| Key management | Zero signing keys to provision, rotate, or protect. | Requires Hub Ed25519 signing keypair, key ID (`kid`), rotation, and backup rules. |
| Replay / audience | Digest exists only in issuing Hub's DB; client binds Hub URL. | Needs explicit `aud`, `jti`, `exp`, `nbf`, and clock-skew handling. |
| Codebase alignment | Matches `nodes.token_sha256`, `fleet_message_principals.token_hash`, and `platform::random_bytes`. | Introduces a new token verification stack for no round-trip savings. |
| Future extensibility | Can later attach an optional Hub-signed receipt for external audit without changing bearer auth. | Adds complexity upfront for a single-Hub SQLite topology. |

**Recommendation:** Use **Option A** (256-bit random opaque bearer with
`brw.` prefix and SHA-256 hex digest storage). Every worker memory read already
hits the Hub to query `memory.db`, so stateless signature verification saves
zero network hops while introducing signing-key lifecycle risk.

### 4.4 Replay, Nonce, Audience, and Scope Constraints

- **Audience binding**: On the client side, the supervisor binds the normalized
  Hub endpoint URL (`scheme://host[:port]`, rejecting userinfo, query, and
  fragment) to the delivery handle so a worker cannot be redirected to leak its
  `brw.*` token to another server. On the Hub side, `grant_digest` is unique to
  the issuing Hub database.
- **Scope confinement**: Only exact `repo:<repo>` scopes are permitted.
  Wildcards (`*`, `repo:*`), `fleet`, `principal:*`, and `collection:*` are
  rejected at admission and never accepted on read.
- **Parameter allowlists**:
  - `search`: only `action`, `query`, `limit` (clamped `<= 20`), and optional
    `scopes` (must equal `["repo:<repo>"]` if provided). `search::parse`
    already rejects unknown fields (such as `include_archived`); the worker
    allowlist additionally rejects `mode`, `query_source`, `session_id`,
    `session_kind`, `sources`, `min_seq`, `ranking`, and `eval`.
  - `card`: only `action`, `card_id`, `scope` (must equal `"repo:<repo>"` if
    provided), `revision`, and `offset` (`push` is rejected on worker input;
    see Section 5.3 for server-side scanner policy).
- **Per-response re-validation**: Before returning `200`, the Hub asserts every
  unblocked search match and every `card` payload has `scope == "repo:<repo>"`.
  Blocked placeholder objects emitted when `request.prompt = true` (containing
  only `card_id`, `blocked`, and optional `code`, per `search.rs:487-492` and
  `scan.rs:161,166`, after `search::run` has already filtered to `allowed`
  scopes) are exempted from the `scope` field check so a blocked hit or
  `scan::Unavailable` Hub does not fail the entire response with `403`. Any
  other shape or mismatched `scope` fails closed with
  `403 worker_memory_refused`.

## 5. Concurrency and Failure Semantics

### 5.1 Shared Hub Writer and Arbiter Boundaries

On `main`, `engines/hub/src/writer/mod.rs` and `arbiter.rs` enforce a single
Hub write thread (`hub-writer`) and a strict `memory -> hub` lock order metered
by `Arbiter`. PR #3224 violated this by opening a raw read-write SQLite
connection in `spawn_blocking` and holding `BEGIN IMMEDIATE` on `hub.db` while
running 2-second `memory.db` searches.

This design restores strict separation:

1. **Grant mutations (`admit`, `issue`, `revoke`, `sweep`)** execute as
   replayable `writer::Command`s on the shared Hub `Writer`:
   - **Ownership & unavailable writer**: `memory::Store`
     (`engines/hub/src/memory/mod.rs:174-200`) does not currently hold a Hub
     `writer::Writer` handle or a `maintenance` refresh hook. Keep
     `memory::Store` focused on `memory.db` and `hub`/`lookups` reader pools,
     and attach the Hub `writer::Writer` and `maintenance` handle to
     `MemoryRoute` (or a `WorkerGrantService` owned by `MemoryRoute`) so grant
     mutations and lazy-schema refreshes stay outside `Store`. When `memory` is
     the only native family and `Writer::start` fails at startup
     (`main.rs:2123-2127`), `writer` is `None`; worker grant mutations
     (`admit`, `issue`, `revoke`) must fail closed with `503`
     (`memory_action_unavailable`, matching `read_stats` at
     `engines/hub/src/memory/mod.rs:1860-1865`).
   - `admit`, `issue`, `revoke`: `Budget { durable: true, ... }` (uses the
     512-slot durable reserve; returns `504 writer-timeout` on deadline expiry).
   - `sweep`: submitted via `Writer::sweeps` (`durable: false`, 250 ms budget).
   - **Replay safety**: Because `Writer` may replay `Command::apply` once after
     a whole-batch SQLite abort, `grant_id` (for `admit`) and the 32-byte
     bearer + its SHA-256 `grant_digest` (for `issue`) are generated **before**
     submitting the `Command`. A replay executes the same deterministic SQL
     with the same digest; `issue` uses an idempotent CAS check so a retry
     after an aborted commit succeeds cleanly without minting a second bearer.
2. **Worker reads (`search`, `card`)** **never acquire a Hub write lock**, and
   **never parse policy JSON on `lookups`**:
   - **Step 1a (Credential lookup on `lookups` `ReaderPool`)**: Hash the
     `brw.*` token, resolve `worker_memory_grants` by `grant_digest` in
     constant time, and check the indexed row predicates (`state = 'active'`,
     `now_ms < expires_ms` and `deadline_ms`, `nodes` row live with matching
     `enrolled_at` and `token_sha256`, and `fleet_reservations.state = 'active'`
     with strict UTC `expires_at > now_ms` if `reservation_id` is non-null).
     Keeping `lookups` strictly to indexed row lookups protects Hub-wide
     credential admission from `503 credential-lookup` starvation.
   - **Step 1b (Monotonic policy-revision fence on `hub` `ReaderPool`)**:
     Read `fleet_policy_meta.current_revision` on `Store::hub` (not `lookups`).
     Because both Rust (`policy_write.rs`) and Python (`fleet_hub_policy.py`,
     via `--route-mode policy=proxy` or proxied admin `POST /policy` actions)
     insert into `fleet_policy_revisions`, any in-memory cache **must** detect
     new revisions by reading `current_revision` from `hub.db` rather than
     relying on Rust-only commit hooks. To avoid re-scanning
     `[policy_version, current_revision]` on every unrelated policy commit,
     use either:
     - **Option 1 (Preferred)**: a bounded per-`(node_id, repo)` entry storing
       `(scanned_through_rev, last_revoked_rev)`. Whenever
       `current_revision > scanned_through_rev` (or on cache miss/eviction,
       re-bootstrapping from `fleet_policy_revisions`), scan only
       `(scanned_through_rev, current_revision]` on `Store::hub`, advancing
       `last_revoked_rev` on any revision that omits `repo`, is missing/gapped,
       or fails JSON parsing, then advance `scanned_through_rev = current_revision`.
       Liveness is then `O(1)`: `policy_version > last_revoked_rev` and
       `current_revision` delegates `repo`.
     - **Option 2**: a bounded per-`(node_id, repo, policy_version)` cache
       entry storing `(verified_through_rev, still_valid)` that scans only the
       incremental delta `(verified_through_rev, current_revision]` on
       `Store::hub`.
     In both options, if `current_revision < policy_version`, if any revision
     in the scanned range is missing/gapped, if any JSON document fails to
     parse, or if any revision omits `repo` (matched via
     `normalize_repository_key`) from
     `memory.local_worker_reads.<node_id>.repositories`, fail closed
     (`403 worker_memory_refused`).
   - **Step 2 (Memory read on memory `ReaderPool`)**: Pin a read-only
     `memory.db` snapshot with a 2 s SQLite progress handler, run
     `verifier::check` and `auth::has_right` for the delegating node on
     `repo:<repo>`, execute `search::run` or `reads(..., "card", ...)`, and
     re-validate all returned scopes.
   - **Step 3 (Post-read liveness fence on `lookups` + `hub` `ReaderPool`s)**:
     Re-run the indexed liveness check by `grant_id` on `lookups` and the
     cached monotonic policy check on `hub` at `clock.now_ms()` before emitting
     `200`. If the grant was revoked, expired, or policy-fenced while the read
     executed, discard the result and return `403 worker_memory_refused`.

**Trade-off analysis (pre/post read fence vs Hub write lock):** Holding
`BEGIN IMMEDIATE` on `hub.db` during a memory search blocks every fleet
heartbeat, claim lease, policy write, and memory authority batch for up to 2 s
per worker request, creating a self-inflicted DoS. A pre-read + post-read check
using indexed `lookups` queries plus cached monotonic policy verdicts on the
`hub` WAL reader pool avoids holding any Hub write lock, keeps `lookups` free
of JSON parsing, and ensures any revocation committed before the response is
sent blocks delivery. The only remaining window is a revocation committed after
Step 3 while response bytes flush over TCP, which is inherent to HTTP and
matches how `Node` and `Principal` reads already behave.

### 5.2 Multiple Workers and Concurrent Runs

- Uniqueness constraint is `(node_id, run_id, seat, attempt_id)` (plus
  `UNIQUE(decision_id, attempt_id)` when `decision_id IS NOT NULL`).
- Multiple workers in parallel waves of the same run (`seat-a:1`, `seat-b:1`)
  each receive an independent grant and independent local delivery handle.
- Bounded caps enforced inside `admit` (under `Writer`):
  - At most **64** active/admitted grants per `node_id`.
  - At most **16** active/admitted grants per `(node_id, run_id)`.
  - Exceeding either cap fails closed with `429` or `403 worker_memory_refused`
    (with telemetry counter `brigade_hub_worker_grant_cap_refusals_total`).
- Supervisor process tracking uses `(run_dir, seat, attempt_id)` instead of a
  coarse `run_dir`-wide mutex, allowing parallel wave dispatch while still
  serializing recovery on the same attempt slot.

### 5.3 Visibility, Search, and Memory Subsystem Implications

- **Retrieval history (`memory_retrieval_history`)**: Worker `search` never
  enqueues `retrieval_history::search`; `retrieval_use` is rejected with `403`.
  Interactive `Credential::Node` sessions are completely unaffected.
- **Read counts (`memory_read_days` / `memory_read_totals`)**: Worker reads do
  **not** increment `ReadCounts` in v1 (see Open Question 3). This prevents a
  prompt-injected or runaway worker loop from inflating card access frequency
  and distorting D2 access-weighted memory care cadence.
- **Content-guard scanner**: On current `main`, `engines/hub/src/memory/search.rs`
  runs `scan::prompt_hit` **only** when `request.prompt` is true (`query_source`
  in `{"prompt", "push", "connector"}`), and `engines/hub/src/memory/mod.rs`
  checks stored `memory_scans` clean receipts on `card` **only** when `push` is
  true. Ordinary `search` and `card` reads are unscanned. Because worker
  requests reject client-supplied `query_source` and `push`, the worker handler
  must make an explicit server-side choice:
  - **Recommended for v1**: Force `request.prompt = true` (with `request.push = false`)
    server-side inside the worker `search` handler so search hits pass through
    `scan::prompt_hit` before entering a worker's prompt context. Note that
    with `request.push = false`, `scan::prompt_hit` blocks non-private rules
    and strips `U+034F`/`U+200C` (`engines/hub/src/memory/scan.rs:156-179`)
    while allowing `Scan::Private` text through (matching local prompt loads on
    the same host; remote egress blocking requires `request.push = true`).
    Worker `card` reads remain unscanned local reads (matching ordinary node
    `card` reads) unless maintainers opt into `push` clean-receipt gating
    (requiring live-head-only `card` reads with current `memory_scans` clean
    receipts).
- **Audit and telemetry**:
  - Emit Prometheus counters on `/metrics`:
    `brigade_hub_worker_grants_total{event="admitted|issued|revoked|expired|refused"}`
    and `brigade_hub_worker_reads_total{action="search|card",outcome="ok|refused|unavailable"}`.
  - Structured audit log lines record `grant_id`, domain-separated 24-hex
    correlation hashes of `(node_id, run_id)` and `(node_id, run_id, attempt_id)`,
    `time_ms`, and `reason`. Raw bearers, digests, queries, and card text are
    never logged.

## 6. Storage and Schema Migration (Additive v51)

### 6.1 Database Ownership

- **`hub.db`** owns `worker_memory_grants` because `hub.db` already owns
  `nodes`, `fleet_policy_meta`, `fleet_policy_revisions`,
  `fleet_route_decisions`, and `fleet_reservations`. Keeping grants in `hub.db`
  makes liveness and policy-revision checks single-DB atomic queries.
- **`memory.db`** requires **zero schema changes**.

### 6.2 Proposed Table and Indexes

```sql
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

CREATE UNIQUE INDEX IF NOT EXISTS worker_memory_grants_decision_attempt
    ON worker_memory_grants (decision_id, attempt_id)
    WHERE decision_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS worker_memory_grants_node_state
    ON worker_memory_grants (node_id, state, expires_ms);

CREATE INDEX IF NOT EXISTS worker_memory_grants_run_node
    ON worker_memory_grants (run_id, node_id, state);

CREATE INDEX IF NOT EXISTS worker_memory_grants_sweep
    ON worker_memory_grants (state, deadline_ms, expires_ms, ended_ms);
```

### 6.3 Lazy Family (`lazy-v51.json`) vs Eager v51 Table

Per `engines/hub/schema/VARIANTS.md`, `hub.db` stays at `PRAGMA user_version = 51`
with two additive patterns:

1. **Lazy family in `engines/hub/schema/lazy-v51.json` (Recommended)**:
   - Fresh v51 hubs leave `worker_memory_grants` absent until the first
     `worker_grant_admit` (or `ensure_schema` call).
   - Rust's native `/memory` route ensures the `worker_memory_grants` family
     through the audited shared `Writer` (`lazy::EnsureCommand`) on first use
     (matching `work_edges` and `fleet_model_inventory`), and **must** call
     `maintenance.refresh_schema().await` whenever `EnsureCommand` returns
     `changed == true` (matching `engines/hub/src/main.rs:492-502`). Without
     `refresh_schema()`, the SQLite `DataVersion` change flips
     `storage.schema.ready()` to `false` and fails all subsequent non-GET Hub
     requests with `503 schema-changed` (`main.rs:1065-1067`). Python retains
     an identical `ensure_schema(conn)` helper for `--engine python` rollback
     and direct library/test callers.
   - Read/lookup paths (`authenticate`, `worker_grant_status`, `sweep`) treat
     an absent `worker_memory_grants` table as "no grants exist" (zero DDL on
     read paths, zero startup cost on hubs that never enable worker grants).
   - Older Rust binaries and Python upstream rollbacks continue to open v51
     databases cleanly.
2. **Eager v51 startup table (Alternative)**:
   - Added to `fleet_hub.init_db` and `fleet_hub_schema_repair.py` (as PR #3224
     did). Requires adding `before-worker-grants` / `with-worker-grants`
     snapshots in `lockstep.py` and regenerating
     `registry/skills/verify-brigade/storage-parity-golden.json`.

### 6.4 Lockstep and Parity Update Checklist

When implementing PR 1 (schema slice):

- Add the `worker_memory_grants` family to Python's schema module, wire it
  into `engines/hub/schema/lockstep.py`, and add `"worker_memory_grants"` to
  the expected family list in `engines/hub/src/schema/lazy.rs`
  (`catalog_covers_expected_families`).
- Regenerate `engines/hub/schema/required.json`, `lazy-v51.json`,
  `migrate-v51.json`, and `repair-v51.json` via `lockstep.py --generate`, and
  regenerate `engines/hub/schema/variant-inventory.json` via
  `engines/hub/schema/inventory.py`.
- If the eager alternative is chosen instead of `lazy-v51.json`, also update
  `registry/skills/verify-brigade/storage-parity-golden.json`.
- Verify rollback parity: a database initialized by Rust `ensure-schema` or
  first-use lazy creation must pass Python `fleet_hub.init_db` and vice versa.

## 7. Windows and macOS Compatibility and Portability

### 7.1 Why PR #3224 Failed Windows CI

Inspection of PR #3224's GitHub Actions logs (`windows-affected-shard (1/3)`
and `(2/3)`) shows two distinct facts:

1. **Immediate CI failure**: Shard 1/3 timed out on `test_native_orca_cli.py`
   (900 s) and shard 2/3 failed on `test_mcp_http.py` (pre-existing Windows
   flakes unrelated to worker grants).
2. **Actual portability gap in PR #3224**: `run_grant_delivery.py` explicitly
   refused all non-Linux hosts (`if sys.platform != "linux": raise DeliveryRefusal`),
   relying on `/run/user/<uid>`, `/proc/self/fdinfo/<fd>`, `/proc/self/mountinfo`,
   `tmpfs`, `os.geteuid()`, and `dir_fd` / `O_NOFOLLOW`. Its Python test suites
   were Linux-only, meaning Windows CI never exercised the worker-grant
   supervisor contract or fail-closed refusal paths.

### 7.2 Cross-Platform Support Matrix

| Component | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Hub server (`engines/hub`, Rust) | Full support (`/dev/urandom`) | Full support (`/dev/urandom`) | Full support (`BCryptGenRandom` via `platform::random_bytes`) |
| Worker CLI client (`brigade memory`) | Full support | Full support once delivery backend lands | Full support once delivery backend lands |
| Supervisor grant delivery (v1) | **Tier 1**: verified `/run/user/<uid>` `tmpfs`, `0700` dir / `0600` file, `O_NOFOLLOW` + `dir_fd` | Fail closed with `worker_memory_unsupported_platform` until Tier 2 | Fail closed with `worker_memory_unsupported_platform` until Tier 2 |
| Supervisor grant delivery (Tier 2 follow-up) | Optional inherited FD (`pass_fds`) or `tmpfs` | Per-user `DARWIN_USER_TEMP_DIR` (`0700`/`0600`, `O_NOFOLLOW`, `fstat` UID check) OR inherited read-only pipe FD (`pass_fds`) | Named pipe (`\\.\pipe\brigade-worker-grant-<rand>`, owner-only DACL) OR `%LOCALAPPDATA%\Temp` owner-ACL file with `FILE_ATTRIBUTE_TEMPORARY` |

Note on **inherited pipe / `pass_fds`**: passing the bearer through a
one-shot anonymous pipe FD (`BRIGADE_WORKER_GRANT_FD`) avoids touching the
filesystem on both Linux and macOS and guarantees kernel cleanup on process
exit. However, multi-process CLI harnesses that close FDs > 2 before invoking
`brigade memory` cannot read an inherited FD unless wrapped. Therefore, v1
keeps verified `tmpfs` file delivery on Linux and treats macOS/Windows backends
(or a dual-mode pipe/file transport) as an explicit follow-up slice (PR 5).

Standalone launches with `worker_memory = "off"` (the default) must remain 100%
unaffected on Linux, macOS, and Windows.

## 8. Test Strategy

### 8.1 Hub Rust Tests (`engines/hub`)

- **Lifecycle & CAS**: `admit -> issue -> read -> revoke`; second `issue`
  returns `200 already_issued` without bearer; `issue` after `revoke`/`expired`
  returns `403`; replay of `Command::apply` after simulated SQLite batch abort
  preserves exact `grant_digest` and single disclosure.
- **Issue #2615 isolation**:
  - Worker `search` returns repo-scoped matches and writes **0 rows** to
    `memory_retrieval_history` and **0 increments** to `memory_read_days`.
  - Worker `retrieval_use`, `put`, `retire`, `handoff`, `propose`, `grant`,
    `log`, `status`, `read_stats` all return `403 worker_memory_refused`.
  - Interactive `Credential::Node` `search` + `retrieval_use` continues to
    record history unchanged.
- **Route & scope confinement**: `brw.*` token rejected with `403` on `/health`,
  `/ready`, `/metrics`, `/policy`, `/messages`, `/claims`, `/events`,
  `/worklore` (and on `/memory` when `app.memory` is `None` or
  `--worker-grants=off`), while `?token=brw.*` returns `401`; cross-repo,
  `fleet`, `principal:*`, `collection:*`, and wildcard scopes rejected.
- **Authority fencing**: node revocation, node token rotation, node
  re-enrollment, verifier flagging (`verifier::set`), malformed/expired
  `fleet_reservations.expires_at`, missing/gapped policy revisions, and
  monotonic policy revision removal (`v+1` removes repo, `v+2` re-adds repo ->
  still refused).
- **Concurrency & writer safety**: parallel worker reads across 16 concurrent
  grants while `hub-writer` commits heartbeats/claims and `memory/writer`
  commits card writes; verify zero `SQLITE_BUSY` starvation and clean
  post-read revocation fencing.
- **Maintenance sweep**: bounded 256-row expiry and 7-day tombstone purge.

### 8.2 Schema & Parity Tests

- `pytest tests/test_hub_schema_lockstep.py`
- `cargo test --locked --manifest-path engines/hub/Cargo.toml schema::lazy`
- `tests/test_verify_brigade_storage_parity.py`
- Rollback test: Rust lazy-created `worker_memory_grants` opened by Python
  `fleet_hub.init_db` and queried cleanly under `--engine python`.

### 8.3 Python Supervisor, Delivery, and CLI Tests

- Split tests into:
  - `tests/test_run_worker_memory.py` (**cross-platform**, runs on Linux,
    macOS, and Windows CI): mocks delivery backend to test supervisor state
    machine, env scrubbing, crash recovery at every journal phase, parallel
    wave isolation, and non-Linux fail-closed refusal when opted in.
  - `tests/test_run_grant_delivery_linux.py` (**Linux-only**): exercises real
    `/run/user/<uid>` `tmpfs` checks, symlink/`O_NOFOLLOW` refusals, mode/UID
    mismatch, mount-ID verification, and cleanup retry.
- Verify default-off standalone direct worker dispatch makes zero Hub calls.

## 9. Rollout, Shadow, and Opt-In Controls

Activation requires **all three** gates (all default to off):

1. **Hub policy allowlist**:
   `memory.local_worker_reads.<node_id>.repositories = ["<repo_identity>"]` in
   fleet policy (absent/empty by default).
   - **Validation contract** (must be implemented identically in
     `engines/hub/src/policy_doc.rs::parse_memory` and
     `src/brigade/fleet_policy.py::parse_memory`, both of which use closed
     `reject_unknown` allowlists and shared constants):
     - `local_worker_reads` is optional (omitted from canonical output when
       absent so older policy digests do not change).
     - When present, it is a mapping of at most `MAX_RECORDS` (`256`)
       `<node_id>` keys, each matching `NAME_PATTERN`
       (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`) and excluding `"unknown"`
       (matching `wire::valid_node` at `engines/hub/src/wire.rs:62-69` and
       `registration.rs:132`), sorted by key.
     - Each node entry is a closed mapping whose only allowed key is
       `repositories`, a list of at most `MAX_LIST_ITEMS` (`64`) strings.
     - Each repository string must match `IDENTITY_PATTERN`
       (`^[A-Za-z0-9][A-Za-z0-9._/@:-]{0,255}$`) with `len <= 200` (which
       guarantees every accepted entry also satisfies Rust's
       `ids::valid_scope("repo:<repo>")`, since `IDENTITY_PATTERN` excludes
       `*`, `"`, `\`, and non-graphic bytes). Matching `fleet_policy.py:936-958`,
       canonical JSON preserves the original repository identity strings
       (sorted) and **rejects** entries that are empty after
       `normalize_repository_key` or collide with another entry in the same
       node's list after `normalize_repository_key` (rather than silently
       rewriting or deduplicating them). Policy delegation checks compare
       `normalize_repository_key(grant.repo)` against the node's list, while
       `worker_memory_grants.repo` retains the exact case-sensitive `memory.db`
       scope identity.
2. **Hub mode flag**: `--worker-grants=off|shadow|enforce` (default `off` in
   initial PRs; `shadow` runs admission/revocation telemetry and logs would-be
   refusals while supervisors keep standalone behavior; `enforce` enables live
   worker memory reads).
3. **Client roster opt-in**: per-seat / roster setting
   `worker_memory = "off" | "hub-read"` (default `"off"`).

**Rollback**:
- Instant fleet-wide kill switch: clear `memory.local_worker_reads` in fleet
  policy (monotonic revision fencing immediately invalidates every active grant)
  or pass `--worker-grants=off`.
- Per-machine rollback: set roster `worker_memory = "off"`.
- **Binary downgrade requirement**: Before downgrading to a pre-grant Hub
  binary (Rust or Python), operators **must** publish a policy revision that
  removes `memory.local_worker_reads`, because older binaries enforce a closed
  `memory` allowlist and will reject policy parsing if that key remains in the
  current revision.
- Engine rollback: `--engine python` remains schema-compatible with v51.

## 10. Security Review Checklist

- [ ] **Threat model documented**: same-UID hostile process can already read
      the node credential; worker grants isolate ordinary and prompt-injected
      workers from accidental writes and retrieval-history poisoning (#2615).
- [ ] **No token leakage**: `brw.*` bearer never appears in process `argv`,
      environment variables, run journals, Hub/client logs, HTTP error bodies,
      or SQLite tables (digest-only storage).
- [ ] **Constant-time digest checks**: `subtle::ConstantTimeEq` on every
      credential comparison.
- [ ] **Single-disclosure CAS**: `worker_grant_issue` discloses `bearer` once;
      replays never mint a second token or re-emit the bearer.
- [ ] **Hub-enforced scope**: `search` and `card` force `repo:<repo>` server
      side and re-validate every returned row's `scope`.
- [ ] **Retrieval-history and read-count isolation**: `Credential::Worker`
      cannot write `memory_retrieval_history` or distort `memory_read_days`.
- [ ] **Non-`/memory` hard block**: `main.rs` inspects all `Authorization`
      headers via `get_all("authorization")` (rejecting duplicate headers) and
      refuses `Bearer brw.*` (case-insensitive RFC 6750 scheme with whitespace
      trimming) at the top of `handle_inner` (before `/health`, `/metrics`, and
      `/ready`) with `403` on all non-`/memory` routes and on `/memory` when
      `app.memory` is `None` or `--worker-grants=off`; `GET`/`POST`
      `?token=brw.*` continues to return `401` and non-`GET`/`POST`
      `?token=brw.*` never authenticates.
- [ ] **Env scrubbing**: `BRIGADE_FLEET_*`, `BRIGADE_MEMORY_*`, and
      `BRIGADE_MESSAGES_*` stripped from worker child environment (matching
      `src/brigade/dot/process.py`).
- [ ] **Fail-closed on every error**: DB busy, missing policy, verifier flag
      mismatch, expired reservation, delivery check failure, or unsupported OS
      never falls back to node credentials.
- [ ] **DoS bounds**: active grant caps (64/node, 16/run), 1 h TTL cap, 2 s
      read progress handler, no Hub write lock held during reads, 256-row sweep
      chunks.
- [ ] **Protected paths untouched**: `engines/hub/src/memory/scan.rs` and
      `registry/skills/verify-brigade/control-brigade.py` remain unchanged.

## 11. Open Questions Requiring Maintainer Decision

1. **Fleet route-decision coupling vs direct-local admission**:
   - *Option A*: Require an active `fleet_route_decisions` + `fleet_reservations`
     row (matching PR #3224), tying worker grants strictly to Hub-routed
     dispatches.
   - *Option B (Recommended)*: Make `decision_id` and `reservation_id` optional
     (nullable) on `worker_memory_grants`. When present, the Hub enforces
     `fleet_reservations.state = 'active'` and clamps `deadline_ms` to
     strictly parsed UTC `reservation.expires_at` (failing closed if malformed or
     expired); when absent (local direct CLI worker on an enrolled node), the
     Hub enforces `policy_version`, node liveness, and the 1 h TTL cap. This
     unblocks local `brigade run` workers immediately without waiting for a
     fleet routing transport.
2. **Schema placement (`lazy-v51.json` vs eager v51)**:
   - Confirm `lazy-v51.json` first-use creation (recommended) vs eager startup
     table in `fleet_hub.init_db` + `storage-parity-golden.json`.
3. **Read-count (`memory_read_days`) attribution**:
   - Confirm excluding `Credential::Worker` reads from `ReadCounts`
     (recommended) so automated worker searches do not skew D2 access-weighted
     memory care cadence.
4. **Concurrent workers per run**:
   - Confirm keying uniqueness by `(node_id, run_id, seat, attempt_id)` with
     caps (64/node, 16/run) so parallel `brigade run` / `run_batch` waves can
     all hold grants simultaneously.
5. **Cross-platform delivery strategy for macOS/Windows**:
   - Confirm shipping Linux `tmpfs` delivery first (PR 3) and adding macOS/Windows
     in PR 5, or decide whether to adopt inherited pipe FD (`pass_fds`) for
     Unix upfront.
6. **Transport scope after #3646**:
   - Confirm targeting `src/brigade/run_transport.py` local direct CLI workers
     for v1, leaving remote/T3 transports for the Rust transport successor.

## 12. Recommended Implementation Sequence (Post-Approval)

| PR | Scope | Owned Surfaces | Gate / Verification |
| --- | --- | --- | --- |
| **PR 1: Schema & Lockstep** | Add `worker_memory_grants` as a `lazy-v51.json` family with Python `ensure_schema` parity and `lazy.rs` catalog update. | `engines/hub/schema/{lockstep.py,inventory.py,required.json,lazy-v51.json,migrate-v51.json,repair-v51.json,variant-inventory.json}`, `engines/hub/src/schema/lazy.rs`, Python schema module, lockstep tests. | `pytest tests/test_hub_schema_lockstep.py`, `cargo test ... schema::lazy`, `test_verify_brigade_storage_parity.py`, Python/Rust rollback test. |
| **PR 2: Hub Rust Core & Policy** | `memory.local_worker_reads` policy validation (Rust + Python parity), `Credential::Worker`, `engines/hub/src/memory/worker_grant.rs` + tests, `Writer` commands (`admit`, `issue`, `revoke`, `sweep`) + `maintenance.refresh_schema()` wiring, `lookups` + `hub` `ReaderPool` `search`/`card` with cached monotonic policy fence, pre-route `brw.*` 403 guard in `main.rs`, `Sweep::WorkerGrants`, `/metrics`, `--worker-grants` flag. | `engines/hub/src/{main.rs,policy_doc.rs,memory_route.rs,memory/**,maintenance/**}`, `src/brigade/fleet_policy.py`, policy parity tests. | `cargo test --locked --manifest-path engines/hub/Cargo.toml`, policy parity pytest, `writer_front` concurrency tests, Issue #2615 isolation tests. |
| **PR 3: Linux Delivery & Supervisor** | `run_grant_delivery.py` (Linux `tmpfs`), `run_worker_memory.py` + recovery journal wired into `run_transport.py` direct workers, `BRIGADE_MEMORY_*` env scrubbing, roster opt-in (default `off`). | `src/brigade/{run_grant_delivery.py,run_worker_memory.py,run_transport.py,roster.py}`, cross-platform + Linux-only pytest suites. | Focused pytest on Linux + Windows CI verification of cross-platform contract tests. |
| **PR 4: Worker CLI & Operator Docs** | Wire `brigade memory search` / `brigade memory hub card` to `BRIGADE_WORKER_GRANT_PATH`, end-to-end Issue #2615 test, update `docs/technical-guide.md`, `docs/memory-operations.md`, and `changelog.d/`. | `src/brigade/{cli/memory.py,memory_hub_cmd.py,memory_hub_client.py}`, end-to-end tests, `docs/`, `changelog.d/`. | End-to-end Hub + CLI test, `test_docs_index_links.py`, `content-guard`. |
| **PR 5: macOS/Windows Portability & Shadow Rollout** | Add macOS/Windows delivery backends (or pipe transport), shadow-mode telemetry validation, and overload soak tests. | `src/brigade/run_grant_delivery*.py`, platform tests, runbook notes. | macOS + Windows CI delivery tests, shadow telemetry soak. |
