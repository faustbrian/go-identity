package postgres

import (
	"context"
	"encoding/hex"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PhonePasswordResetRequestSuppressionMigrationSource expands native phone
// reset-request preparation with an immutable suppression marker, so a request
// for an absent, unverified or ineligible account can keep the registered
// request's exact key mapping without inventing a recipient subject. Base must
// contain the provenance expansion, its validation and the provenance cutoff,
// in order; Version < ValidationVersion < IndexVersion follow every base step.
//
// Ship binaries that read both catalog states (the historical phone input
// readers accept the original and the suppression-aware cutoff body and range
// index) before applying this source. Binaries older than that keep working
// except their historical-input readiness, which fails closed. Writers that do
// not set the marker are unaffected: the cutoff still refuses every unmarked
// new NULL-subject phone preparation.
//
// The three steps commit separately. The expansion adds a nullable column with
// no default (a metadata-only change), a NOT VALID shape check, the
// suppression-aware cutoff body and a marker immutability trigger, under a
// two-second lock timeout. The validation scans under SHARE UPDATE EXCLUSIVE.
// The index step runs CREATE INDEX CONCURRENTLY alone outside a transaction,
// because CONCURRENTLY cannot share a transaction block; it never blocks reads
// or writes. go-migrations' PostgreSQL runner bounds a non-transactional step
// with its session statement_timeout (five minutes by default, set with
// postgres.WithStatementTimeout); give large tables a budget that fits the
// build. An interrupted index build leaves an invalid index, which readers
// ignore: they fall back to the original range index with a residual marker
// filter. PostgreSQL keeps maintaining an invalid index on every write until
// it is dropped. To recover, run DROP INDEX CONCURRENTLY
// identity.request_key_mappings_phone_reset_historical_input_v2 and rerun the
// unapplied step; a rerun without the drop fails rather than trusting the
// invalid index.
//
// Forward-only: there is no down migration. Reverted code ignores the marker
// column, constraint, trigger and index.
type PhonePasswordResetRequestSuppressionMigrationSource struct {
	Base              migrations.Source
	Version           migrations.Version
	ValidationVersion migrations.Version
	IndexVersion      migrations.Version
}

const (
	phoneResetRequestSuppressionMigrationName           = "identity_phone_reset_request_preparation_suppression"
	phoneResetRequestSuppressionValidationMigrationName = "identity_phone_reset_request_preparation_suppression_validate"
	phoneResetRequestSuppressionIndexMigrationName      = "identity_phone_reset_historical_input_range_index_v2"
)

// Load appends the three steps without database access or changing prior
// migration bytes. The existing runner owns application and retry.
func (s PhonePasswordResetRequestSuppressionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version || s.IndexVersion <= s.ValidationVersion || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidRequestKey()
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
	if len(history)+3 > migrations.MaxMigrationFiles {
		return nil, invalidRequestKey()
	}
	phases := []struct{ name, sql string }{
		{"identity_phone_reset_request_preparation_provenance", phoneResetRequestPreparationProvenanceSQL},
		{"identity_phone_reset_request_preparation_provenance_validate", phoneResetRequestPreparationProvenanceValidateSQL},
		{"identity_phone_reset_request_preparation_provenance_cutoff", phoneResetRequestPreparationProvenanceCutoffSQL},
	}
	matched := 0
	var previous migrations.Version
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version {
			return nil, invalidRequestKey()
		}
		previous = step.Version()
		switch step.Name() {
		case phoneResetRequestSuppressionMigrationName, phoneResetRequestSuppressionValidationMigrationName, phoneResetRequestSuppressionIndexMigrationName:
			return nil, invalidRequestKey()
		}
		for i, phase := range phases {
			if step.Name() != phase.name {
				continue
			}
			expected, err := migrations.NewMigration(step.Version(), phase.name, migrations.TransactionModeDefault, phase.sql, "")
			if err != nil || step != expected || matched != i {
				return nil, invalidRequestKey()
			}
			matched++
		}
	}
	if matched != len(phases) {
		return nil, invalidRequestKey()
	}
	expand, err := migrations.NewMigration(s.Version, phoneResetRequestSuppressionMigrationName, migrations.TransactionModeDefault, phoneResetRequestSuppressionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, phoneResetRequestSuppressionValidationMigrationName, migrations.TransactionModeDefault, phoneResetRequestSuppressionValidateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	index, err := migrations.NewMigration(s.IndexVersion, phoneResetRequestSuppressionIndexMigrationName, migrations.TransactionModeNone, historicalPhoneResetInputSuppressedIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), expand, validate, index), nil
}

// The shape admits only TRUE on an exact native phone reset preparation
// without a subject; FALSE is not a marker value. The explicit NOT NULL keeps
// a NULL identity from passing the CHECK as unknown.
var phoneResetRequestSuppressionSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.request_key_mappings
 ADD COLUMN ` + phoneResetRequestSuppressedColumn + ` boolean,
 ADD CONSTRAINT identity_phone_reset_request_preparation_suppressed_shape CHECK (
 ` + phoneResetRequestSuppressedColumn + ` IS NULL OR (
  ` + phoneResetRequestSuppressedColumn + ` AND phone_reset_request_preparation_subject_id IS NULL
  AND method='POST' AND route_id='` + phoneResetRequestOutputPurpose + `'
  AND request_preparation_identity IS NOT NULL
  AND request_preparation_identity=decode('` + hex.EncodeToString(phoneResetRequestInputIdentity[:]) + `','hex'))) NOT VALID;
CREATE OR REPLACE FUNCTION identity.guard_phone_reset_request_preparation_provenance_cutoff() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$` + phoneResetRequestSuppressedCutoffBody + `$$;
CREATE FUNCTION identity.guard_phone_reset_request_preparation_suppressed() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
BEGIN
 RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='identity_phone_reset_request_preparation_suppressed_immutable',
  MESSAGE='immutable phone request preparation suppression';
END;
$$;
CREATE TRIGGER request_key_mapping_phone_reset_preparation_suppressed
 BEFORE UPDATE ON identity.request_key_mappings
 FOR EACH ROW WHEN (NEW.` + phoneResetRequestSuppressedColumn + ` IS DISTINCT FROM OLD.` + phoneResetRequestSuppressedColumn + `)
 EXECUTE FUNCTION identity.guard_phone_reset_request_preparation_suppressed();`

const phoneResetRequestSuppressionValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.request_key_mappings VALIDATE CONSTRAINT identity_phone_reset_request_preparation_suppressed_shape;`

var historicalPhoneResetInputSuppressedIndexSQL = `CREATE INDEX CONCURRENTLY ` + historicalPhoneResetInputSuppressedIndexName + `
 ON identity.request_key_mappings(namespace,tenant_id,command_id)
 WHERE ` + historicalPhoneResetInputSuppressedSelectionPredicate + `;`
