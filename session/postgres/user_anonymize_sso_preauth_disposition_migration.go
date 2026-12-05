package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeSSOPreAuthDispositionMigrationSource expands retained pre-auth
// history after PreAuthMigrationSource in the same Schema. Allocate two
// permanent ordered versions after the installed history and compose them with
// the native migrations Runner. Install this prerequisite before enabling an
// SSO record-disposal consumer. Existing intact rows and old-format writes remain
// valid; installation disposes no record and changes no original identity,
// cookie digest, deadline, issuance bookkeeping or one-use evidence.
//
// The first transaction adds nullable, default-free markers and an enforced
// NOT VALID pair check while atomically relaxing the record NOT NULL attribute.
// Its brief ACCESS EXCLUSIVE lock is bounded by a local two-second lock timeout;
// it scans and rewrites no existing rows. The second transaction validates
// populated rows with a SHARE UPDATE EXCLUSIVE lock and the same acquisition
// bound, permitting ordinary reads and writes during the scan. Apply through an
// operator-owned context bounded to the installation window. A timeout rolls
// back its step and permits native replay. Existing unmanaged columns or
// constraints fail rather than being silently adopted.
//
// The pair check permits only a present record without markers, or a SQL NULL
// record with all four markers in issued or consumed state. Reserved rows must
// retain their record; the original state and one-use constraints remain intact.
// Generation uses numeric storage with the existing version domain's positive
// uint64 predicate in the pair check, avoiding a constrained-domain addition
// that would rewrite populated rows. The disposal digest identifies the original
// full record, not its cookie digest. The profile digest retains a bounded
// comparison of trusted origin, callback, action and purpose after disposal;
// exact SSO historical recovery requires those configured values to match.
// Storage enforces each digest's nonzero 32-byte shape, not its provenance.
// Cascade text follows the kernel's 22-character DDL shape,
// not full ParseCascadeID validation. This prerequisite grants no disposal or
// reader authority and adds no consumer. Reverting code retains this forward-only
// schema; restoring NOT NULL would fail after record disposal, so no down
// migration is supplied.
type UserAnonymizeSSOPreAuthDispositionMigrationSource struct {
	Schema            string
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = UserAnonymizeSSOPreAuthDispositionMigrationSource{}

// Load returns two immutable, forward-only transactional migrations without I/O.
// Nil context, invalid schema, unordered or out-of-range versions produce no
// history; cancellation and deadline errors are preserved. Calls are safe
// concurrently and returned slices do not share caller-owned storage.
func (s UserAnonymizeSSOPreAuthDispositionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_sso_preauth_disposition_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	schema := pgx.Identifier{s.Schema}.Sanitize()
	expandSQL := strings.ReplaceAll(userAnonymizeSSOPreAuthDispositionExpandSQL, "@schema@", schema)
	expand, err := migrations.NewMigration(s.Version, "identity_session_sso_preauth_transactions_disposition", migrations.TransactionModeDefault, expandSQL, "")
	if err != nil {
		return nil, err
	}
	validateSQL := strings.ReplaceAll(userAnonymizeSSOPreAuthDispositionValidateSQL, "@schema@", schema)
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_session_sso_preauth_transactions_disposition_validate", migrations.TransactionModeDefault, validateSQL, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{expand, validate}, nil
}

// PreAuthMigrationSource's record length check accepts SQL NULL once NOT NULL
// is relaxed. Installing the enforced pair check in that same ALTER leaves no
// intermediate writer state with partial disposal evidence. All original state,
// unique claims, issuance and one-use constraints are untouched.
const userAnonymizeSSOPreAuthDispositionExpandSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE @schema@.preauth_transactions
 ADD COLUMN disposal_cascade_id text COLLATE "C",
 ADD COLUMN disposal_generation numeric,
 ADD COLUMN disposal_record_sha256 bytea,
 ADD COLUMN disposal_profile_sha256 bytea,
 ADD CONSTRAINT preauth_transactions_record_disposition CHECK (
  (record IS NOT NULL
   AND disposal_cascade_id IS NULL AND disposal_generation IS NULL
   AND disposal_record_sha256 IS NULL AND disposal_profile_sha256 IS NULL)
  OR
  (record IS NULL AND state IN('issued','consumed')
   AND disposal_cascade_id IS NOT NULL AND disposal_cascade_id ~ '^[A-Za-z0-9_-]{22}$'
   AND disposal_generation IS NOT NULL AND disposal_generation>=1
   AND disposal_generation<=18446744073709551615 AND scale(disposal_generation)=0
   AND disposal_record_sha256 IS NOT NULL AND octet_length(disposal_record_sha256)=32
   AND disposal_record_sha256<>decode(repeat('00',32),'hex')
   AND disposal_profile_sha256 IS NOT NULL AND octet_length(disposal_profile_sha256)=32
   AND disposal_profile_sha256<>decode(repeat('00',32),'hex'))
 ) NOT VALID,
 ALTER COLUMN record DROP NOT NULL;`

const userAnonymizeSSOPreAuthDispositionValidateSQL = `SET LOCAL lock_timeout = '2s';
ALTER TABLE @schema@.preauth_transactions VALIDATE CONSTRAINT preauth_transactions_record_disposition;`
