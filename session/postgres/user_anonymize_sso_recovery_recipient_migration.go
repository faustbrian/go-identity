package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeSSORecoveryRecipientMigrationSource installs the optional
// recipient-order partial index after SSORecoverySessionMigrationSource in the
// same Schema. Permanently allocate Version after the installed history and
// compose both sources with the native migrations Runner. Existing history,
// complete recovery records and unique claims remain unchanged. Only rows
// retaining record are indexed; the original recovery history requires this
// column, so all original rows qualify. This prerequisite supplies no disposal
// consumer, backfill or terminal effect. There is no destructive downgrade;
// reverting dependent code retains the index.
//
// Apply outside any enclosing transaction with an operator-owned context bounded
// to the installation window. Concurrent creation permits reads and writes but
// scans retained recovery sessions, consumes build I/O and storage, and can wait
// for older transactions. Check long transactions and disk headroom before
// installation. Failure or cancellation can leave an invalid index: inspect
// pg_index.indisvalid and indisready plus the exact key columns and predicate,
// not just its name. Recovery requires explicitly dropping an invalid index
// concurrently before retrying; an existing valid index requires explicit
// operator adoption. This source never silently adopts either state.
type UserAnonymizeSSORecoveryRecipientMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeSSORecoveryRecipientMigrationSource{}

// Load returns one immutable, forward-only, nontransactional index migration
// without I/O. Nil context, invalid schema and versions outside 1..MaxInt64
// produce no history; cancellation and deadline errors are preserved. Calls are
// safe concurrently and returned slices do not share caller-owned storage.
func (s UserAnonymizeSSORecoveryRecipientMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_sso_recovery_recipient_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sql := strings.ReplaceAll(userAnonymizeSSORecoveryRecipientIndexSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	migration, err := migrations.NewMigration(s.Version, "identity_session_sso_recovery_sessions_recipient_order", migrations.TransactionModeNone, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{migration}, nil
}

// SSORecoverySessionMigrationSource guarantees one record per tenant/session.
// Reordering that primary key by recipient supplies a complete, stable session
// order. Excluding disposed records keeps future bounded drains from repeatedly
// scanning a growing digest-only prefix without releasing unique claims.
const userAnonymizeSSORecoveryRecipientIndexSQL = `CREATE INDEX CONCURRENTLY sso_recovery_sessions_recipient_order ON @schema@.sso_recovery_sessions(tenant_id,recipient_id,session_id) WHERE record IS NOT NULL;`
