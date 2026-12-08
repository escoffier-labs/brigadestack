package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/escoffier-labs/brigade/engines/evidence-ledger/internal/archive"
)

const readTimeoutEnv = "BRIGADE_EVIDENCE_TIMEOUT_SECONDS"

func startReadBudget(requested string) (context.Context, context.CancelFunc, error) {
	// Match the outer brigade evidence stats timeout, reserving time for
	// process startup, cleanup and JSON output. An explicit budget can only
	// shorten that deadline.
	outer := 30.0
	if raw, ok := os.LookupEnv(readTimeoutEnv); ok {
		seconds, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil || math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds <= 0 {
			return nil, nil, fmt.Errorf("%s must be a positive finite number of seconds", readTimeoutEnv)
		}
		outer = seconds
	}
	seconds := outer - min(outer/5, 5)
	budget := time.Duration(min(seconds*float64(time.Second), float64(math.MaxInt64/2)))
	if requested != "" {
		request, err := time.ParseDuration(requested)
		if err != nil || request <= 0 {
			return nil, nil, fmt.Errorf("--budget must be a positive duration")
		}
		budget = min(budget, request)
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	return ctx, cancel, nil
}

func openMigratedForRead(ctx context.Context, paths Paths) (*sql.DB, error) {
	db, err := archive.OpenContext(ctx, paths.DBPath)
	if err != nil {
		return nil, err
	}
	if err := archive.MigrateContext(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func cmdStats(args []string, out, errw io.Writer) int {
	values, bools, rest, err := splitFlags(args, map[string]bool{"budget": true}, map[string]bool{"json": true})
	if err != nil {
		return fatalf(errw, "stats: %s", err)
	}
	if len(rest) != 0 {
		return fatalf(errw, "usage: "+program+" stats [--json] [--budget 25s]")
	}
	ctx, cancel, err := startReadBudget(values["budget"])
	if err != nil {
		return fatalf(errw, "stats: %s", err)
	}
	defer cancel()

	paths := ResolvePaths()
	stats := map[string]any{
		"generated_at": time.Now().UTC().Format(time.RFC3339Nano),
		"db_path":      paths.DBPath,
	}
	db, err := openMigratedForRead(ctx, paths)
	if err == nil {
		defer db.Close()
		stats["db_size_bytes"] = fileSize(paths.DBPath)
		err = archiveStats(ctx, db, stats)
		if err == nil {
			err = ctx.Err()
		}
	}
	timedOut := errors.Is(err, context.DeadlineExceeded)
	if err != nil && !timedOut {
		return fatalf(errw, "stats: %s", err)
	}
	stats["timed_out"] = timedOut
	if bools["json"] {
		writeJSON(out, stats)
		return 0
	}
	if timedOut {
		fmt.Fprintln(out, "partial results (deadline exceeded)")
	}
	totals, _ := stats["totals"].(map[string]any)
	for _, name := range []string{"sources", "collections", "items", "artifacts", "relations", "unresolved_relations"} {
		if count, ok := totals[name]; ok {
			fmt.Fprintf(out, "%s=%v ", name, count)
		}
	}
	fmt.Fprintf(out, "db=%s\n", paths.DBPath)
	return 0
}

func archiveStats(ctx context.Context, db *sql.DB, stats map[string]any) error {
	totals := make(map[string]any)
	if err := archiveTotals(ctx, db, totals); err != nil {
		if len(totals) > 0 {
			stats["totals"] = totals
		}
		return err
	}
	stats["totals"] = totals
	for _, section := range []struct{ name, query, order string }{
		{"by_source", `select s.kind as source_kind, count(i.id) as items from sources s left join items i on i.source_id = s.id group by s.kind`, "source_kind"},
		{"by_item_kind", `select kind, count(*) as items from items group by kind`, "items desc, kind"},
		{"by_actor_type", `select coalesce(a.type,'') as actor_type, count(i.id) as items from items i left join actors a on a.id = i.actor_id group by coalesce(a.type,'')`, "items desc, actor_type"},
		{"by_collection_kind", `select c.kind as collection_kind, count(i.id) as items from collections c left join items i on i.collection_id = c.id group by c.kind`, "items desc, collection_kind"},
		{"by_day", `select substr(coalesce(created_at,''),1,10) as day, count(*) as items from items group by day order by day desc limit 60`, "day desc"},
		{"recent_imports", `select source_kind, source_path, source_hash, completed_at, item_count, warning_count from imports order by completed_at desc limit 10`, "completed_at desc"},
	} {
		// The driver interrupts QueryContext's first step, while later
		// Rows.Next calls only interrupt lock waits. Complete the aggregate
		// and sort before returning the first row.
		query := "with section as materialized (" + section.query + ") select * from section order by " + section.order
		rows, err := db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		result, err := rowsToMaps(rows)
		_ = rows.Close()
		if err != nil {
			return err
		}
		if result == nil {
			result = []map[string]any{}
		}
		stats[section.name] = result
	}
	return readStatCount(ctx, db, stats, "scan_manifest_total", "select count(*) from source_scans")
}

func archiveTotals(ctx context.Context, db *sql.DB, totals map[string]any) error {
	for _, counter := range []struct{ name, query string }{
		{"sources", `select count(*) from sources`},
		{"collections", `select count(*) from collections`},
		{"actors", `select count(*) from actors`},
		{"items", `select count(*) from items`},
		{"events", `select count(*) from events`},
		{"artifacts", `select count(*) from artifacts`},
		{"relations", `select count(*) from relations`},
		{"unresolved_relations", unresolvedRelationCountSQL},
		{"imports", `select count(*) from imports`},
		{"warnings", `select count(*) from import_warnings`},
		{"source_scan_manifests", `select count(*) from source_scans`},
	} {
		if err := readStatCount(ctx, db, totals, counter.name, counter.query); err != nil {
			return err
		}
	}
	return nil
}

func readStatCount(ctx context.Context, db *sql.DB, into map[string]any, name, query string) error {
	var count int64
	if err := db.QueryRowContext(ctx, query).Scan(&count); err != nil {
		return err
	}
	into[name] = count
	return nil
}
