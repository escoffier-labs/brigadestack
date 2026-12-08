package app

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestBudgetedReadsComplete(t *testing.T) {
	withTempHome(t)
	t.Setenv("BRIGADE_EVIDENCE_TIMEOUT_SECONDS", "30")
	runOK(t, "import", "codex", repoPath(t, "testdata/harnesses/codex-session.fixture.jsonl"), "--json")

	stats := runJSON(t, "stats", "--json")
	if stats["timed_out"] != false || stats["totals"].(map[string]any)["items"].(float64) < 1 {
		t.Fatal("expected full statistics")
	}
	sessions := runJSON(t, "sessions", "list", "--json")
	if sessions["timed_out"] != false || len(sessions["sessions"].([]any)) != 1 {
		t.Fatal("expected a complete session listing")
	}
	empty := runJSON(t, "sessions", "list", "--source", "no-match", "--json")
	rows, present := empty["sessions"]
	if empty["timed_out"] != false || !present || rows != nil {
		t.Fatalf("expected sessions: null for a complete listing with no matches, got %v", empty)
	}
}

func TestBudgetedReadsReturnPartialOnStartupLock(t *testing.T) {
	withTempHome(t)
	t.Setenv("BRIGADE_EVIDENCE_TIMEOUT_SECONDS", "30")
	runOK(t, "init")
	// Rollback journal mode forces the archive's WAL setup to wait on this
	// connection. Use an independent lock holder and keep it open throughout.
	holder, err := sql.Open("sqlite", ResolvePaths().DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	holder.SetMaxOpenConns(1)
	if _, err := holder.Exec("pragma journal_mode=delete; begin exclusive"); err != nil {
		t.Fatal(err)
	}
	defer holder.Exec("rollback")

	started := time.Now()
	stats := runJSON(t, "stats", "--budget=40ms", "--json")
	if stats["timed_out"] != true || stats["totals"] != nil || stats["scan_manifest_total"] != nil {
		t.Fatal("expected a startup timeout without counters")
	}
	sessions := runJSON(t, "sessions", "list", "--budget=40ms", "--json")
	rows, ok := sessions["sessions"].([]any)
	if sessions["timed_out"] != true || !ok || len(rows) != 0 {
		t.Fatal("expected an empty array on startup timeout")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("startup lock outlasted the read budgets: %v", elapsed)
	}
}

func TestBudgetedStatsKeepCompletedCountersOnQueryDeadline(t *testing.T) {
	withTempHome(t)
	t.Setenv("BRIGADE_EVIDENCE_TIMEOUT_SECONDS", "30")
	db, _, err := openMigrated()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Keep earlier counts cheap and make one counter exceed the budget.
	if _, err := db.Exec(`
alter table source_scans rename to original_source_scans;
create view source_scans as
with recursive numbers(n) as (
  select 1 union all select n+1 from numbers where n < 1000000000
)
select n from numbers;`); err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	stats := map[string]any{}
	err = archiveStats(ctx, db, stats)
	totals, ok := stats["totals"].(map[string]any)
	if !errors.Is(err, context.DeadlineExceeded) || !ok || totals["items"] != int64(0) {
		t.Fatal("expected the completed counters on a query timeout")
	}
	if totals["source_scan_manifests"] != nil || stats["by_source"] != nil || stats["scan_manifest_total"] != nil {
		t.Fatal("unfinished counter and sections must be omitted")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("SQLite computation outlasted budget: %v", elapsed)
	}
}

func TestBudgetedSessionListKeepsCompletedRows(t *testing.T) {
	withTempHome(t)
	t.Setenv("BRIGADE_EVIDENCE_TIMEOUT_SECONDS", "30")
	db, _, err := openMigrated()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Metadata for the second sorted row takes longer than the budget.
	if _, err := db.Exec(`
insert into sources(id, kind, created_at, updated_at) values ('s', 'codex', '', '');
insert into collections(id, source_id, external_id, kind, name) values
 ('first', 's', 'first', 'agent_session', 'first'),
 ('second', 's', 'second', 'agent_session', 'second');
insert into items(id, source_id, collection_id, external_id, kind, created_at, content_hash, raw_json, ingest_seq) values
 ('a', 's', 'first', 'a', 'message', '2024-02-01', 'digest-a', '{}', 1),
 ('b', 's', 'second', 'b', 'message', '2024-01-01', 'digest-b', '{}', 2);
insert into item_metadata(item_id, key, value) values ('a', 'project', 'fixture'), ('b', 'project', 'slow');
alter table item_metadata rename to original_item_metadata;
create view item_metadata as
select item_id, key, case when value = 'slow' then cast((
  with recursive numbers(n) as (
    select 1 union all select n+1 from numbers where n < 1000000000
  )
  select sum(n) from numbers
) as text) else value end as value from original_item_metadata;`); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	rows, err := listSessionsContext(ctx, db, SessionFilters{}, 50)
	if !errors.Is(err, context.DeadlineExceeded) || len(rows) != 1 ||
		rows[0].CollectionExternalID != "first" {
		t.Fatal("expected only the first completed session")
	}
}
