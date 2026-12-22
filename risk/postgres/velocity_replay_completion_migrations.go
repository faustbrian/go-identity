package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// VelocityReplayCompletionMigrationSource adds the native replay-completion
// ledger and the boot-epoch lineage index. Version reserves two consecutive
// versions after the installed publication lifecycle source: the completion
// table, keyed by tenant, boot epoch and lease generation so at most one
// completion exists per generation; then a separate concurrent unique index on
// velocity_epochs(tenant_id, epoch), so two namespaces of one tenant cannot
// share a boot epoch. The index step runs without a transaction. An interrupted
// build may leave an invalid index: inspect pg_index.indisvalid and drop it
// concurrently before retrying. Existing rows are not backfilled; no
// destructive or down migration is provided. Completion rows reference their
// epoch with ON DELETE RESTRICT: any future epoch pruning must delete the
// epoch's completion rows first.
type VelocityReplayCompletionMigrationSource struct {
	Base    VelocityPublicationLifecycleMigrationSource
	Version migrations.Version
}

var _ migrations.Source = VelocityReplayCompletionMigrationSource{}

// Load appends bounded forward-only history without IO. Invalid allocation,
// nil context or cancellation returns no SQL; base history is kept.
func (s VelocityReplayCompletionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	steps := []struct {
		name string
		mode migrations.TransactionMode
		sql  string
	}{
		{"identity_risk_velocity_replay_completions", migrations.TransactionModeDefault, velocityReplayCompletionsSQL},
		{"identity_risk_velocity_epoch_lineage", migrations.TransactionModeNone, velocityEpochLineageSQL},
	}
	for i, step := range steps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m, err := migrations.NewMigration(s.Version+migrations.Version(i), step.name, step.mode, strings.ReplaceAll(step.sql, "@schema@", schema), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		h = append(h, m)
	}
	return h, nil
}

const velocityReplayCompletionsSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='10s';
CREATE TABLE @schema@.velocity_replay_completions(
 tenant_id text COLLATE "C" NOT NULL,
 namespace_digest bytea NOT NULL,
 epoch bytea NOT NULL,
 generation numeric(20,0) NOT NULL CHECK(generation BETWEEN 1 AND 18446744073709551615),
 event_id bytea NOT NULL CHECK(octet_length(event_id)=16 AND event_id<>decode(repeat('00',16),'hex')),
 command_id text COLLATE "C" NOT NULL CHECK(command_id ~ '^[A-Za-z0-9_-]{22}$'),
 completed_at timestamptz NOT NULL CHECK(isfinite(completed_at)),
 PRIMARY KEY(tenant_id,epoch,generation),
 UNIQUE(event_id),
 FOREIGN KEY(tenant_id,namespace_digest,epoch) REFERENCES @schema@.velocity_epochs(tenant_id,namespace_digest,epoch) ON DELETE RESTRICT
);
`

const velocityEpochLineageSQL = `CREATE UNIQUE INDEX CONCURRENTLY velocity_epoch_tenant_lineage ON @schema@.velocity_epochs(tenant_id,epoch);`
