package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// dropAuditPartitions removes monthly audit partitions that lie entirely
// before cutoff (AUD-3). Dropping a partition is the only way audit rows
// are ever removed; the append-only trigger blocks row deletes.
func dropAuditPartitions(ctx context.Context, pool *pgxpool.Pool, cutoff time.Time) error {
	rows, err := pool.Query(ctx, `
		SELECT c.relname FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid
		JOIN pg_class p ON p.oid = i.inhparent
		WHERE p.relname = 'audit_events' AND c.relname ~ '^audit_events_[0-9]{4}_[0-9]{2}$'`)
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, name := range names {
		month, err := time.Parse("2006_01", name[len("audit_events_"):])
		if err != nil {
			continue
		}
		// The partition covers [month, month+1); drop only if all of it is old.
		if !month.AddDate(0, 1, 0).After(cutoff) {
			if _, err := pool.Exec(ctx, fmt.Sprintf("DROP TABLE %s", pgx.Identifier{name}.Sanitize())); err != nil {
				return fmt.Errorf("drop %s: %w", name, err)
			}
		}
	}
	return nil
}
