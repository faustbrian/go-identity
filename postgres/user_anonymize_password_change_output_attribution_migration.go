package postgres

import (
	"context"
	"math"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePasswordChangeOutputAttributionMigrationSource appends optional
// subject attribution for newly retained native password-change output, then
// separately builds its live-output index concurrently. Base must retain the
// exact published output-retention barrier and its native custody history.
// Version and IndexVersion are new permanent increasing allocations.
//
// The expansion adds a nullable command-row column with no default or backfill.
// Its additive trigger uses the published retention barrier's exact immutable
// keyed subject and active-root check, including its non-waiting root lock.
// Existing native writers need no new supplied field. The independent retention
// and disposition guards, original receipts, generations and progress remain
// unchanged. Retain the additive schema and trigger after code rollback.
//
// Neither phase enrolls legacy output or establishes a complete inventory.
// Previously retained output remains unattributed, even on exact replay. A
// later bounded native attribution operation and separately validated
// completeness fence are required before any consumer may infer clearance
// from this index. Missing or ambiguous legacy ownership must fail closed.
// No observer, acknowledgement, default activation or destructive down is
// supplied here.
//
// Expansion takes an ACCESS EXCLUSIVE command-table lock NOWAIT and performs
// metadata work only; contention fails instead of queueing traffic. The second
// phase runs outside a transaction. Its concurrent build allows ordinary
// writes, but consumes I/O, storage and WAL and may wait for older transactions.
// The migration runner owns its finite scheduling budget. An interrupted build
// can leave an invalid index and dirty migration history. Dropping a verified
// invalid index concurrently does not clear that history. Under go-migrations
// v3.2.2, bind NewRecovery to the original index migration's version and checksum
// and call Runner.Recover: use RecoveryMarkRolledBack only after verifying all
// effects are absent, before retrying, or RecoveryMarkApplied only after the
// exact index definition and its valid, ready and live state are verified.
// No IF NOT EXISTS adopts partial state. Uncoordinated DDL is outside this
// migration's concurrency guarantee.
type UserAnonymizePasswordChangeOutputAttributionMigrationSource struct {
	Base         migrations.Source
	Version      migrations.Version
	IndexVersion migrations.Version
}

// Load supplies two forward-only phases without I/O or changing prior bytes.
func (s UserAnonymizePasswordChangeOutputAttributionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "user_anonymize_password_change_output_attribution_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.IndexVersion <= s.Version || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(history) > migrations.MaxMigrationFiles-2 {
		return nil, invalid
	}
	retentionFound := false
	var previous migrations.Version
	for i, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version ||
			step.Name() == "identity_password_change_output_attribution" || step.Name() == "identity_password_change_live_output_subject_index" {
			return nil, invalid
		}
		previous = step.Version()
		if step.Name() != "identity_password_change_output_retention" {
			continue
		}
		if retentionFound {
			return nil, invalid
		}
		// Reuse the published barrier's prerequisite qualification rather than
		// copying its custody/history rules into another migration owner.
		qualified, err := (UserAnonymizePasswordChangeOutputRetentionMigrationSource{
			Base: passwordChangeOutputAttributionHistorySource(history[:i]), Version: step.Version(),
		}).Load(ctx)
		if err != nil || !slices.Equal(qualified, history[:i+1]) {
			return nil, invalid
		}
		retentionFound = true
	}
	if !retentionFound {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_password_change_output_attribution", migrations.TransactionModeDefault, passwordChangeOutputAttributionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	index, err := migrations.NewMigration(s.IndexVersion, "identity_password_change_live_output_subject_index", migrations.TransactionModeNone, passwordChangeOutputAttributionIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(slices.Clone(history), expand, index), nil
}

type passwordChangeOutputAttributionHistorySource []migrations.Migration

func (s passwordChangeOutputAttributionHistorySource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return slices.Clone(s), nil
}

// Native keyed preparation authenticates actor==subject before retaining the
// immutable mapping (password/postgres/change_keyed_phase.go). Reuse the exact
// published root lookup; this remains valid before replacement custody exists.
var passwordChangeOutputAttributionSubjectSQL = strings.Replace(passwordChangeOutputRetentionRootSQL, "SELECT 1", "SELECT r.actor_id", 1)

var passwordChangeOutputAttributionSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
LOCK TABLE identity.commands IN ACCESS EXCLUSIVE MODE NOWAIT;
ALTER TABLE identity.commands ADD COLUMN password_change_output_subject_id identity.directory_id;
CREATE FUNCTION identity.guard_password_change_output_attribution() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
 mapped_subject text;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF NEW.password_change_output_subject_id IS DISTINCT FROM OLD.password_change_output_subject_id
   OR (OLD.password_change_output_subject_id IS NOT NULL AND
    ROW(NEW.tenant_id,NEW.purpose,NEW.command_id) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.purpose,OLD.command_id)) THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_password_change_output_attribution_guard',MESSAGE='password change output subject is immutable';
  END IF;
  IF OLD.preparation_ciphertext IS NOT NULL OR NEW.preparation_ciphertext IS NULL THEN
   RETURN NEW;
  END IF;
 ELSE
  IF NEW.preparation_ciphertext IS NULL THEN
   IF NEW.password_change_output_subject_id IS NOT NULL THEN
    RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_password_change_output_attribution_guard',MESSAGE='password change output subject requires native output';
   END IF;
   RETURN NEW;
  END IF;
 END IF;
 IF NEW.purpose<>'` + passwordChangeOutputPurpose + `' THEN
  IF NEW.password_change_output_subject_id IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_password_change_output_attribution_guard',MESSAGE='password change output subject requires native operation';
  END IF;
  RETURN NEW;
 END IF;
 SELECT native.actor_id INTO mapped_subject FROM (` + passwordChangeOutputAttributionSubjectSQL + `) native;
 IF NOT FOUND OR (NEW.password_change_output_subject_id IS NOT NULL AND NEW.password_change_output_subject_id<>mapped_subject) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_password_change_output_attribution_guard',MESSAGE='password change output subject requires active native custody';
 END IF;
 NEW.password_change_output_subject_id := mapped_subject;
 RETURN NEW;
END;
$$;
CREATE TRIGGER identity_password_change_output_attribution_insert BEFORE INSERT ON identity.commands
 FOR EACH ROW EXECUTE FUNCTION identity.guard_password_change_output_attribution();
CREATE TRIGGER identity_password_change_output_attribution_update BEFORE UPDATE OF preparation_ciphertext,password_change_output_subject_id,tenant_id,purpose,command_id ON identity.commands
 FOR EACH ROW EXECUTE FUNCTION identity.guard_password_change_output_attribution();`

// NULL subjects deliberately remain in this partial index. Building it does not
// certify their absence or enroll legacy output; a later validation owns that.
const passwordChangeOutputAttributionIndexSQL = `CREATE INDEX CONCURRENTLY commands_password_change_live_output_subject
 ON identity.commands(tenant_id,password_change_output_subject_id,command_id)
 WHERE purpose='identity.password.change' AND preparation_ciphertext IS NOT NULL;`
