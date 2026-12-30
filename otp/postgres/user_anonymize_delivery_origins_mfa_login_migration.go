package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeDeliveryOriginsMFALoginMigrationSource widens the delivery
// origins projection so native Send also records the pre-auth MFA login OTP
// (identity.mfa.otp-send without a user). Apply it after
// UserAnonymizeDeliveryOriginsMigrationSource, allocating its three versions
// in order in the same namespace. Until the last step finishes, Send records
// no origin for MFA login sends and the email export's readiness refuses the
// projection.
//
// The swap is lock-safe: expansion adds the widened check under a temporary
// name NOT VALID, validation scans retained rows without expansion's
// exclusive lock, and the last step drops the original check and renames the
// widened one to otp_delivery_origin_purpose. Each step holds only a short
// lock bounded by lock_timeout. Load is pure and forward-only; reverting code
// leaves the wider check in place, which older Send never violates.
type UserAnonymizeDeliveryOriginsMFALoginMigrationSource struct {
	Schema            string
	Version           migrations.Version
	ValidationVersion migrations.Version
	SwapVersion       migrations.Version
}

var _ migrations.Source = UserAnonymizeDeliveryOriginsMFALoginMigrationSource{}

// Load returns the three swap steps without opening a connection.
func (s UserAnonymizeDeliveryOriginsMFALoginMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.SwapVersion <= s.ValidationVersion || s.SwapVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "otp_delivery_origins_mfa_login_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	quoted := pgx.Identifier{s.Schema}.Sanitize()
	var history []migrations.Migration
	for _, stage := range []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.Version, "identity_otp_delivery_origins_mfa_login_expand", userAnonymizeDeliveryOriginsMFALoginExpandSQL},
		{s.ValidationVersion, "identity_otp_delivery_origins_mfa_login_validate", userAnonymizeDeliveryOriginsMFALoginValidateSQL},
		{s.SwapVersion, "identity_otp_delivery_origins_mfa_login_swap", userAnonymizeDeliveryOriginsMFALoginSwapSQL},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, migrations.TransactionModeDefault, strings.ReplaceAll(stage.sql, "@schema@", quoted), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, step)
	}
	return history, nil
}

const userAnonymizeDeliveryOriginsMFALoginExpandSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.user_anonymize_delivery_origins
 ADD CONSTRAINT otp_delivery_origin_purpose_next CHECK(command_purpose IN('identity.otp.send','identity.mfa.otp-send')) NOT VALID;
`

const userAnonymizeDeliveryOriginsMFALoginValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.user_anonymize_delivery_origins VALIDATE CONSTRAINT otp_delivery_origin_purpose_next;
`

const userAnonymizeDeliveryOriginsMFALoginSwapSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.user_anonymize_delivery_origins DROP CONSTRAINT user_anonymize_delivery_origins_command_purpose_check;
ALTER TABLE @schema@.user_anonymize_delivery_origins RENAME CONSTRAINT otp_delivery_origin_purpose_next TO otp_delivery_origin_purpose;
`

// userAnonymizeDeliveryOriginsMFALoginReadySQL reports, for the quoted
// origins table in $1, whether the table exists and whether the swap
// finished: the validated canonical check is present and the original
// identity.otp.send-only check is gone. The kernel's
// emailDeliveryOTPOriginsReadySQL repeats these constraint names; keep both
// in step.
const userAnonymizeDeliveryOriginsMFALoginReadySQL = `SELECT pg_catalog.to_regclass($1) IS NOT NULL,
 EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass($1) AND c.contype='c'
  AND c.conname='otp_delivery_origin_purpose' AND c.convalidated)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass($1)
  AND c.conname IN('user_anonymize_delivery_origins_command_purpose_check','otp_delivery_origin_purpose_next'))`
