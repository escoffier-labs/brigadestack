package archive

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"strconv"

	"github.com/escoffier-labs/brigade/engines/evidence-ledger/internal/security"
	"modernc.org/sqlite"
)

// OpenContext configures the same archive as Open. The driver applies DSN
// pragmas outside a context, so put only the lock-free busy timeout setting
// there and run database-touching setup with Connect's context.
func OpenContext(ctx context.Context, path string) (*sql.DB, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := security.EnsurePrivateParent(path); err != nil {
		return nil, err
	}
	base, err := sqlite.NewConnector("file:" + path +
		"?_pragma=busy_timeout(" + strconv.Itoa(BusyTimeoutSeconds*1000) + ")")
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(archiveConnector{base})
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	chmodDBFiles(path)
	return db, nil
}

type archiveConnector struct {
	driver.Connector
}

func (c archiveConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	_, err = conn.(driver.ExecerContext).ExecContext(ctx,
		"pragma journal_mode=WAL; pragma synchronous=NORMAL; pragma foreign_keys=ON", nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}
