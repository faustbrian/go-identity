package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// VelocityPublicationLifecycleMigrationSource adds the true native epoch
// lifecycle revision and original publication event head. Version reserves three
// consecutive versions after the installed activation source: nullable/constant
// metadata expansion, NOT VALID constraint, then separate validation. Install
// the complete expansion before selecting canonical publication. Existing rows
// remain revision zero with no invented historical event. Old defaults do not
// read these columns. No backfill or destructive/down migration is provided.
type VelocityPublicationLifecycleMigrationSource struct {
	Base    VelocityActivationMigrationSource
	Version migrations.Version
}

var _ migrations.Source = VelocityPublicationLifecycleMigrationSource{}

// Load appends bounded forward-only expansion history without IO. Invalid
// allocation, nil context or cancellation returns no SQL; base history is kept.
func (s VelocityPublicationLifecycleMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version <= s.Base.Version || s.Version > migrations.Version(math.MaxInt64-2) {
		return nil, identity.InvalidInputError{Field: "risk_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Base.Base.Base.Base.Base.Base.Base.Base.Base.Base.Base.Base.Schema}.Sanitize()
	steps := []struct{ name, sql string }{
		{"identity_risk_epoch_lifecycle_columns", velocityLifecycleColumnsSQL},
		{"identity_risk_epoch_lifecycle_constraint", velocityLifecycleConstraintSQL},
		{"identity_risk_epoch_lifecycle_validate", velocityLifecycleValidateSQL},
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

const velocityLifecycleColumnsSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='10s';
ALTER TABLE @schema@.velocity_epochs
 ADD COLUMN lifecycle_revision numeric(20,0) NOT NULL DEFAULT 0,
 ADD COLUMN publication_lifecycle_event_id bytea;
`

const velocityLifecycleConstraintSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='10s';
ALTER TABLE @schema@.velocity_epochs ADD CONSTRAINT velocity_epoch_lifecycle_revision_valid CHECK(
 lifecycle_revision>=0 AND lifecycle_revision<=18446744073709551615 AND
 ((lifecycle_revision=0 AND publication_lifecycle_event_id IS NULL) OR
 (lifecycle_revision>0 AND publication_lifecycle_event_id IS NOT NULL AND octet_length(publication_lifecycle_event_id)=16
 AND publication_lifecycle_event_id<>decode(repeat('00',16),'hex')))) NOT VALID;
`

const velocityLifecycleValidateSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='10s';
ALTER TABLE @schema@.velocity_epochs VALIDATE CONSTRAINT velocity_epoch_lifecycle_revision_valid;
`
