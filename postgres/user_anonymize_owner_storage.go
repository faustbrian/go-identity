package postgres

import (
	"context"
	"slices"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeOwnerStorageError refuses an anonymize consumer operation, or
// a composition's startup and readiness, when the operator-installed native
// storage that consumer owns is missing or has a different shape. Install the
// documented migration sources with their native runner. It unwraps to
// identity.UnavailableError.
type UserAnonymizeOwnerStorageError struct {
	// Consumer is the frozen anonymize consumer whose storage is missing.
	Consumer string
}

func (e UserAnonymizeOwnerStorageError) Error() string {
	return "identity/postgres: " + e.Consumer + " anonymization storage is missing or changed"
}

func (UserAnonymizeOwnerStorageError) Unwrap() error { return identity.UnavailableError{} }

// UserAnonymizeOwnerStorageTable is one operator-installed table and its
// exact column set, plus triggers it must carry.
type UserAnonymizeOwnerStorageTable struct {
	Schema, Table string
	Columns       []string
	Triggers      []UserAnonymizeOwnerStorageTrigger
}

// UserAnonymizeOwnerStorageTrigger is one user trigger a table must carry, the
// schema-qualified function it must execute and its pg_trigger.tgtype bits
// (timing, level and events). The trigger must also fire in origin sessions
// and carry no column list or WHEN condition.
type UserAnonymizeOwnerStorageTrigger struct {
	Name, Function string
	Type           int16
}

// UserAnonymizeImmutableRowTrigger is the tgtype of a BEFORE UPDATE OR DELETE
// FOR EACH ROW trigger: ROW (1) | BEFORE (2) | DELETE (8) | UPDATE (16).
const UserAnonymizeImmutableRowTrigger int16 = 1 | 2 | 8 | 16

// UserAnonymizeOwnerStorageShape is the catalog shape one consumer's native
// anonymization storage must have.
type UserAnonymizeOwnerStorageShape struct {
	Consumer    string
	Tables      []UserAnonymizeOwnerStorageTable
	Indexes     []string // schema-qualified
	Constraints []string // schema.table.constraint
}

// UserAnonymizeOwnerStorageReader is a transaction or pool on the primary.
type UserAnonymizeOwnerStorageReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// RequireUserAnonymizeOwnerStorage verifies, through q, that each table
// exists with exactly the named columns (no more, no fewer; dropped columns
// ignored), that each named trigger exists on its table, fires in origin
// sessions (enabled or always, not disabled or replica-only), has exactly the
// named tgtype with no column list or WHEN condition and executes exactly the
// named schema-qualified function, that each index exists and that each
// named constraint exists on its table. Column types, constraint definitions,
// trigger function bodies and other objects are not compared: a trigger
// function replaced in place with a body that no longer refuses still
// passes, so its definition stays the operator's responsibility. Owners
// call it inside the same transaction as the operation it guards, so storage
// dropped or altered after startup fails closed with no gap. It never
// installs or adopts storage.
func RequireUserAnonymizeOwnerStorage(ctx context.Context, q UserAnonymizeOwnerStorageReader, shape UserAnonymizeOwnerStorageShape) error {
	if ctx == nil || nilQueryDependency(q) || shape.Consumer == "" || len(shape.Tables) == 0 {
		return identity.InvalidInputError{Field: "user_anonymize_owner_storage"}
	}
	for _, table := range shape.Tables {
		var columns, triggers []string
		if err := q.QueryRow(ctx, `SELECT
 COALESCE((SELECT array_agg(a.attname::text ORDER BY a.attname) FROM pg_catalog.pg_attribute a
  WHERE a.attrelid=to_regclass(pg_catalog.quote_ident($1)||'.'||pg_catalog.quote_ident($2)) AND a.attnum>0 AND NOT a.attisdropped),'{}'),
 COALESCE((SELECT array_agg(t.tgname::text||'='||n.nspname::text||'.'||p.proname::text||'/'||t.tgtype::text ORDER BY t.tgname) FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
  WHERE t.tgrelid=to_regclass(pg_catalog.quote_ident($1)||'.'||pg_catalog.quote_ident($2)) AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND cardinality(t.tgattr::int2[])=0 AND t.tgqual IS NULL),'{}')`,
			table.Schema, table.Table).Scan(&columns, &triggers); err != nil {
			return readFailure(ctx, err)
		}
		want := slices.Sorted(slices.Values(table.Columns))
		if !slices.Equal(columns, want) {
			return UserAnonymizeOwnerStorageError{Consumer: shape.Consumer}
		}
		for _, trigger := range table.Triggers {
			if trigger.Type == 0 || !slices.Contains(triggers, trigger.Name+"="+trigger.Function+"/"+strconv.Itoa(int(trigger.Type))) {
				return UserAnonymizeOwnerStorageError{Consumer: shape.Consumer}
			}
		}
	}
	for _, index := range shape.Indexes {
		var present bool
		if err := q.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, index).Scan(&present); err != nil {
			return readFailure(ctx, err)
		}
		if !present {
			return UserAnonymizeOwnerStorageError{Consumer: shape.Consumer}
		}
	}
	for _, constraint := range shape.Constraints {
		var present bool
		if err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname||'.'||c.relname||'.'||k.conname=$1)`, constraint).Scan(&present); err != nil {
			return readFailure(ctx, err)
		}
		if !present {
			return UserAnonymizeOwnerStorageError{Consumer: shape.Consumer}
		}
	}
	return nil
}

// UserAnonymizePhoneStorageShape is the operator-installed storage of the
// identity/phone owner: PhoneVerificationHistoryMigrationSource's tables and
// PhoneAnonymizationMigrationSource.
func UserAnonymizePhoneStorageShape() UserAnonymizeOwnerStorageShape {
	return UserAnonymizeOwnerStorageShape{
		Consumer: phoneAnonymizationConsumer,
		Tables: []UserAnonymizeOwnerStorageTable{
			{Schema: "identity", Table: "phone_verification_tracking", Columns: []string{"tenant_id", "user_id", "command_id"}},
			{Schema: "identity", Table: "phone_verification_history", Columns: []string{
				"tenant_id", "user_id", "identifier_id", "command_id", "identifier_version", "verification_version", "state", "removed", "recorded_at", "verified_at",
			}},
			{Schema: "identity", Table: "phone_verification_history_retired", Columns: []string{
				"tenant_id", "key_version", "identifier_digest", "command_digest", "identifier_version", "verification_version", "state", "removed",
				"recorded_at", "verified_at", "retired_at", "retain_until",
			}},
			{Schema: "identity", Table: "phone_lifecycle_checkpoints", Columns: []string{
				"tenant_id", "subject_id", "snapshot_id", "generation", "command_id", "user_version", "privacy_epoch", "policy_version",
				"contributor_version", "contract_fingerprint", "content_digest", "retired_count", "history_count", "tracking_deleted", "outcome",
				"occurred_at", "key_version", "acknowledgement",
			}, Triggers: []UserAnonymizeOwnerStorageTrigger{{Name: "keep_phone_lifecycle_checkpoint", Function: "identity.keep_phone_lifecycle_checkpoint", Type: UserAnonymizeImmutableRowTrigger}}},
		},
		// Phone retirement writes several identifiers under one command,
		// which needs the per-identifier uniqueness of the email retirement
		// batch migration.
		Constraints: []string{EmailAnonymizationRetirementConstraint},
	}
}

// EmailAnonymizationRetirementConstraint is the identifier-retirement
// constraint the email anonymization owner relies on, from
// EmailAnonymizationRetirementMigrationSource. Attaching it renames the
// prepared index to the constraint's name, so the constraint alone proves both.
const EmailAnonymizationRetirementConstraint = "identity.identifier_retirements.identifier_retirements_command_target_key"
