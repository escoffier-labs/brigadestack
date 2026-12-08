package app

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/escoffier-labs/brigade/engines/evidence-ledger/internal/archive"
)

func benchmarkSearchArchive(b *testing.B) *sql.DB {
	b.Helper()
	db, err := archive.Open(filepath.Join(b.TempDir(), "search-benchmark.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })
	if err := archive.Migrate(db); err != nil {
		b.Fatal(err)
	}
	insertSyntheticSearchArchive(b, db, 2000)
	return db
}

func BenchmarkSearch(b *testing.B) {
	db := benchmarkSearchArchive(b)
	opts := SearchOpts{Query: "needle", Limit: 20}
	sqlText, params := buildSearchQuery(opts)

	b.Run("plan", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			rows, err := db.Query("explain query plan "+sqlText, params...)
			if err != nil {
				b.Fatal(err)
			}
			for rows.Next() {
				var id, parent, notUsed int
				var detail string
				if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
					_ = rows.Close()
					b.Fatal(err)
				}
			}
			if err := rows.Close(); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("execution", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := search(db, opts); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// Both variants query the same 2,000-row synthetic Codex archive. Twenty
// percent of rows have typed encrypted reasoning metadata.
func BenchmarkRankedSearchQuery(b *testing.B) {
	db := benchmarkSearchArchive(b)
	if _, err := db.Exec(`update sources set kind = 'codex' where id = 'source-1';
update items set metadata_json = case when rowid % 5 = 0
  then '{"event_type":"response_item","payload_type":"reasoning","encrypted":true}'
  else '{"event_type":"response_item","payload_type":"function_call","name":"exec_command","encrypted":false}'
end`); err != nil {
		b.Fatal(err)
	}

	b.Run("before", func(b *testing.B) {
		benchmarkRankedSearchQuery(b, db, SearchOpts{Query: "needle", Limit: 20})
	})
	b.Run("after", func(b *testing.B) {
		benchmarkRankedSearchQuery(b, db, SearchOpts{Query: "needle", Limit: 20, rankedDiscovery: true})
	})
}

func benchmarkRankedSearchQuery(b *testing.B, db *sql.DB, opts SearchOpts) {
	sqlText, params := buildSearchQuery(opts)
	for b.Loop() {
		rows, err := db.Query(sqlText, params...)
		if err != nil {
			b.Fatal(err)
		}
		count := 0
		for rows.Next() {
			count++
		}
		if err := rows.Close(); err != nil {
			b.Fatal(err)
		}
		if err := rows.Err(); err != nil {
			b.Fatal(err)
		}
		if count != opts.Limit {
			b.Fatalf("ranked query returned %d hits, want %d", count, opts.Limit)
		}
	}
}
