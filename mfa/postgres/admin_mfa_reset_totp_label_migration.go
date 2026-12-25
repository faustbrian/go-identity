package mfapostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// AdminMFAResetTOTPLabelMigrationSource appends only the native presentation
// column required by reset after an existing email-change proof history.
// Base must retain authentic TOTP, factor-verification and email-change steps;
// native management and trusted-device proof successors may already exist.
// Allocate Version permanently after every Base step, followed by
// ValidationVersion. Applying this source
// never enables reset, management, authentication, approval or HTTP operations.
//
// The fixed SQL adds the native label shape if absent, or validates the exact
// existing shape when authentic management already supplied it. Expansion
// leaves a new CHECK NOT VALID; commit it before separately validating under
// PostgreSQL's weaker SHARE UPDATE EXCLUSIVE lock. Both steps are required
// before reset readiness. Existing validated native management stays validated.
// It does not
// rewrite any proof-purpose CHECK, create management effects, erase data or
// pretend an earlier management migration was applied. Reverting runtime code
// retains this additive schema; no destructive downgrade is supplied.
type AdminMFAResetTOTPLabelMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

var _ migrations.Source = AdminMFAResetTOTPLabelMigrationSource{}

// Load returns a copied immutable prefix and two forward-only native steps.
// Missing, substituted, repeated or out-of-order native predecessors and
// invalid allocation return no partial history. Load performs no IO; the native
// migration runner owns statement deadlines, locking and transaction lifetime.
func (s AdminMFAResetTOTPLabelMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "mfa_admin_reset_totp_label_migration"}
	if ctx == nil || s.Base == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	base := reflect.ValueOf(s.Base)
	//glippy:ignore missing-enum-switch-case -- only nilable kinds may call IsNil; other source kinds continue to normal validation.
	switch base.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Func, reflect.Slice, reflect.Chan, reflect.Interface:
		if base.IsNil() {
			return nil, invalid
		}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	var previous migrations.Version
	var totp, proof, email bool
	seen := make(map[string]bool)
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version {
			return nil, invalid
		}
		previous = step.Version()
		var expected string
		switch step.Name() {
		case "identity_mfa_totp_factors":
			totp, expected = true, totpFactorSQL
		case "identity_mfa_factor_verifications":
			if !totp {
				return nil, invalid
			}
			proof, expected = true, factorVerificationSQL
		case "identity_mfa_factor_management":
			if !proof || email {
				return nil, invalid
			}
			expected = factorManagementSQL
		case "identity_mfa_email_change_factor_use":
			if !proof {
				return nil, invalid
			}
			email, expected = true, emailChangeFactorSQL
		case "identity_mfa_trusted_device_revoke_factor_expand":
			if !email {
				return nil, invalid
			}
			expected = trustedDeviceRevokeFactorExpansionSQL
		case "identity_mfa_trusted_device_revoke_factor_validate":
			if !seen["identity_mfa_trusted_device_revoke_factor_expand"] {
				return nil, invalid
			}
			expected = trustedDeviceRevokeFactorValidationSQL
		case "identity_mfa_trusted_device_revoke_factor_cutover":
			if !seen["identity_mfa_trusted_device_revoke_factor_validate"] {
				return nil, invalid
			}
			expected = trustedDeviceRevokeFactorCutoverSQL
		case "identity_mfa_admin_reset_totp_label_storage":
			return nil, invalid
		case "identity_mfa_admin_reset_totp_label_expand", "identity_mfa_admin_reset_totp_label_validate":
			return nil, invalid
		}
		if expected != "" {
			if seen[step.Name()] || step.UpSQL() != expected || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalid
			}
			seen[step.Name()] = true
		}
	}
	if !totp || !proof || !email {
		return nil, invalid
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	expansion, err := migrations.NewMigration(s.Version, "identity_mfa_admin_reset_totp_label_expand", migrations.TransactionModeDefault, adminMFAResetTOTPLabelExpansionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_admin_reset_totp_label_validate", migrations.TransactionModeDefault, adminMFAResetTOTPLabelValidationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), expansion, validation), nil
}

// FactorManagementMigrationSource owns the original column definition. Reset
// needs that presentation slot, not management's narrower proof CHECK or its
// mutation-effect table. Validate both the native added shape and a preexisting
// native column under the same lock; do not adopt an arbitrary same-name field.
// PostgreSQL 18 sql-altertable documents constant defaults as metadata-only and
// NOT VALID as avoiding the CHECK scan. Do not combine validation into this
// transaction: its ACCESS EXCLUSIVE lock remains held until commit.
const adminMFAResetTOTPLabelExpansionSQL = `SET LOCAL lock_timeout='5s';
LOCK TABLE identity_mfa.totp_factors IN ACCESS EXCLUSIVE MODE;
DO $precondition$
DECLARE
 label_attribute smallint;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
  WHERE attrelid='identity_mfa.totp_factors'::regclass AND attname='label'
   AND attnum>0 AND NOT attisdropped) THEN
  ALTER TABLE identity_mfa.totp_factors
   ADD COLUMN label text NOT NULL DEFAULT '';
  ALTER TABLE identity_mfa.totp_factors
   ADD CONSTRAINT totp_factors_label_check CHECK(octet_length(label)<=128 AND label !~ '[[:cntrl:]]') NOT VALID;
 END IF;
 SELECT a.attnum INTO label_attribute
 FROM pg_catalog.pg_attribute a
 JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attrelid='identity_mfa.totp_factors'::regclass AND a.attname='label'
  AND a.attnum>0 AND NOT a.attisdropped AND a.attnotnull AND a.attislocal AND a.attinhcount=0
  AND a.atttypid='text'::regtype AND a.atttypmod=-1 AND a.attndims=0
  AND a.attgenerated='' AND a.attidentity=''
  AND a.attcollation='pg_catalog."default"'::regcollation
  AND pg_catalog.pg_get_expr(d.adbin,d.adrelid)='''''::text';
 IF label_attribute IS NULL OR NOT EXISTS(
  SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid='identity_mfa.totp_factors'::regclass
   AND c.conname='totp_factors_label_check' AND c.contype='c'
   AND c.conislocal AND NOT c.connoinherit
   AND c.conkey=ARRAY[label_attribute]
   AND pg_catalog.pg_get_expr(c.conbin,c.conrelid)='((octet_length(label) <= 128) AND (label !~ ''[[:cntrl:]]''::text))'
 ) OR EXISTS(
  SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid='identity_mfa.totp_factors'::regclass
   AND label_attribute=ANY(c.conkey) AND c.contype<>'n'
   AND c.conname<>'totp_factors_label_check'
 ) OR EXISTS(
  SELECT 1 FROM pg_catalog.pg_index i
  WHERE i.indrelid='identity_mfa.totp_factors'::regclass
   AND i.indisunique AND label_attribute=ANY(i.indkey)
 ) THEN
  RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='mfa_admin_reset_totp_label_predecessor',MESSAGE='native reset label storage required';
 END IF;
END
$precondition$;
`

const adminMFAResetTOTPLabelValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_mfa.totp_factors VALIDATE CONSTRAINT totp_factors_label_check;
`
