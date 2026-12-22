package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// VelocityUnavailableLifecycleMigrationSource retains the latest original
// risk_valkey.epoch_unavailable.v1 event head and the lifecycle revision it
// produced, beside the publication head. Version reserves two consecutive
// versions after the installed publication lifecycle source: nullable columns
// with a NOT VALID constraint, then separate validation. A withdrawal advances
// the epoch's lifecycle revision from a publication head, so each activation
// is withdrawn at most once. Existing rows keep no withdrawal event; none is
// invented. No backfill or down migration is provided.
//
// The Reference installs these two steps as versions 1017 and 1018 in their
// own ledger namespace, after the publication lifecycle steps 1012..1014 and
// the replay-completion steps 1015..1016 of the same velocity chain. Ledgers
// are per namespace, so the kernel's shared-ledger 1012..1019 and every other
// Reference allocation are untouched; no reserved version in this chain or in
// that namespace is reused.
type VelocityUnavailableLifecycleMigrationSource struct {
	Base    VelocityPublicationLifecycleMigrationSource
	Version migrations.Version
}

var _ migrations.Source = VelocityUnavailableLifecycleMigrationSource{}

// Load appends bounded forward-only history without IO. Invalid allocation,
// nil context or cancellation returns no SQL; base history is kept.
func (s VelocityUnavailableLifecycleMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version <= s.Base.Version+2 || s.Version > migrations.Version(math.MaxInt64-1) {
		return nil, identity.InvalidInputError{Field: "risk_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Base.Base.Base.Base.Base.Base.Base.Base.Base.Base.Base.Base.Base.Schema}.Sanitize()
	steps := []struct{ name, sql string }{
		{"identity_risk_epoch_unavailable_lifecycle", velocityUnavailableLifecycleColumnSQL},
		{"identity_risk_epoch_unavailable_lifecycle_validate", velocityUnavailableLifecycleValidateSQL},
	}
	for i, step := range steps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m, err := migrations.NewMigration(s.Version+migrations.Version(i), step.name, migrations.TransactionModeDefault, strings.ReplaceAll(step.sql, "@schema@", schema), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		h = append(h, m)
	}
	return h, nil
}

const velocityUnavailableLifecycleColumnSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='10s';
ALTER TABLE @schema@.velocity_epochs
 ADD COLUMN unavailable_lifecycle_revision numeric(20,0),
 ADD COLUMN unavailable_lifecycle_event_id bytea;
ALTER TABLE @schema@.velocity_epochs ADD CONSTRAINT velocity_epoch_unavailable_lifecycle_valid CHECK(
 (unavailable_lifecycle_revision IS NULL AND unavailable_lifecycle_event_id IS NULL) OR
 (unavailable_lifecycle_revision IS NOT NULL AND unavailable_lifecycle_event_id IS NOT NULL AND
 unavailable_lifecycle_revision>=2 AND unavailable_lifecycle_revision<=lifecycle_revision
 AND octet_length(unavailable_lifecycle_event_id)=16 AND unavailable_lifecycle_event_id<>decode(repeat('00',16),'hex')
 AND unavailable_lifecycle_event_id IS DISTINCT FROM publication_lifecycle_event_id)) NOT VALID;
`

const velocityUnavailableLifecycleValidateSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='10s';
ALTER TABLE @schema@.velocity_epochs VALIDATE CONSTRAINT velocity_epoch_unavailable_lifecycle_valid;
`
