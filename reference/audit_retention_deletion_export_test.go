package reference

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// AuditRetentionDeletionProbe runs the retention role probe over pool, so
// tests can prove it refuses logins the running graph cannot be given.
func AuditRetentionDeletionProbe(ctx context.Context, pool *pgxpool.Pool, role string) error {
	return (&auditRetentionDeletionState{pool: pool, role: role}).check(ctx)
}
