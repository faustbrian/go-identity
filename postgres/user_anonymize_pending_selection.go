package postgres

import (
	"context"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizePendingCursor resumes a settlement pass after the last
// selected cascade. The zero cursor starts at the first pending cascade.
type UserAnonymizePendingCursor struct {
	tenant  string
	cascade string
	set     bool
}

// UserAnonymizePendingPage is one bounded page of a settlement pass. Next
// resumes after its last cascade; More reports whether the page was full.
type UserAnonymizePendingPage struct {
	Scopes []UserAnonymizeCascadeScope
	Next   UserAnonymizePendingCursor
	More   bool
}

// UserAnonymizePendingReader is a transaction or pool on the primary.
type UserAnonymizePendingReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// SelectPendingUserAnonymizeCascades reads up to limit (1..64) pending
// anonymization cascades, in any tenant, in (tenant, cascade) order after the
// cursor. It is for a trusted settlement worker only, reads without locking
// and grants nothing: settle each through UserAnonymizeSettlementService,
// which observes and locks the closure itself and reports an open one as
// pending. Each call examines at most limit index entries; keep the returned
// cursor and resume until More is false, then start again from the zero
// cursor. Install UserAnonymizePendingIndexMigrationSource after
// UserAnonymizeSettlementMigrationSource.
func SelectPendingUserAnonymizeCascades(ctx context.Context, q UserAnonymizePendingReader, after UserAnonymizePendingCursor, limit int) (UserAnonymizePendingPage, error) {
	var page UserAnonymizePendingPage
	if ctx == nil || nilQueryDependency(q) || limit < 1 || limit > 64 {
		return page, identity.InvalidInputError{Field: "user_anonymize_pending_selection"}
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return page, identity.InvalidInputError{Field: "user_anonymize_pending_selection"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var tenant, cascade *string
	if after.set {
		tenant, cascade = &after.tenant, &after.cascade
	}
	rows, err := q.Query(call, selectPendingUserAnonymizeCascadesSQL, tenant, cascade, limit)
	if err != nil {
		return page, readFailure(call, err)
	}
	defer rows.Close()
	for rows.Next() {
		var t, c, u, generation string
		if err := rows.Scan(&t, &c, &u, &generation); err != nil {
			return UserAnonymizePendingPage{}, identity.UnavailableError{}
		}
		g, err := strconv.ParseUint(generation, 10, 64)
		if err != nil || g == 0 {
			return UserAnonymizePendingPage{}, identity.UnavailableError{}
		}
		page.Scopes = append(page.Scopes, UserAnonymizeCascadeScope{TenantID: identity.TenantID(t), UserID: identity.UserID(u), CascadeID: identity.CascadeID(c), Generation: g})
		page.Next = UserAnonymizePendingCursor{tenant: t, cascade: c, set: true}
	}
	if err := rows.Err(); err != nil || call.Err() != nil {
		return UserAnonymizePendingPage{}, readFailure(call, err)
	}
	if len(page.Scopes) == 0 {
		page.Next = after
	}
	page.More = len(page.Scopes) == limit
	return page, nil
}

// The row-value keyset matches the partial index order, so each page is one
// bounded index range scan over pending cascades only.
const selectPendingUserAnonymizeCascadesSQL = `SELECT tenant_id,cascade_id,user_id,generation::text FROM identity.user_anonymize_cascades
 WHERE state='pending' AND ($1::text IS NULL OR (tenant_id,cascade_id)>($1::text,$2::text))
 ORDER BY tenant_id,cascade_id LIMIT $3`

// UserAnonymizePendingIndexMigrationSource adds the partial index the
// settlement sweep pages through. Install it outside a transaction after
// UserAnonymizeSettlementMigrationSource; it rewrites no rows.
type UserAnonymizePendingIndexMigrationSource struct {
	Version migrations.Version
}

// Load returns one non-transactional migration without I/O.
func (s UserAnonymizePendingIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "user_anonymize_pending_index_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_user_anonymize_cascades_pending", migrations.TransactionModeNone, userAnonymizePendingIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

const userAnonymizePendingIndexSQL = `CREATE INDEX CONCURRENTLY user_anonymize_cascades_pending
 ON identity.user_anonymize_cascades(tenant_id,cascade_id) INCLUDE (user_id,generation) WHERE state='pending';`
