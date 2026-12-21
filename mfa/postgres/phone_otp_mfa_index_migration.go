package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PhoneOTPMFAConfirmedTOTPIndexMigrationSource appends the confirmed-TOTP access
// path required by selected phone-OTP MFA admission. Base must retain the exact
// original authority and TOTP migrations; allocate Version permanently after
// that namespace's complete history. No existing migration or factor is changed.
//
// The single CREATE INDEX CONCURRENTLY stage requires TransactionModeNone in
// the native runner. Install it before selecting the dependent phone-MFA service.
// The caller owns a bounded runner context and build I/O/disk headroom. A failed
// build can leave an invalid index and dirty migration history: inspect the
// physical object, remove only confirmed partial effects concurrently, then use
// checksum-bound Runner.Recover before retrying. Same-name objects are not adopted.
// Code rollback can retain the additive index; no destructive down migration,
// backfill, factor authority or uniqueness restriction is supplied.
type PhoneOTPMFAConfirmedTOTPIndexMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load returns copied, forward-only history without I/O. Missing, substituted,
// duplicate or unordered native predecessors and invalid versions return no
// partial result. Cancellation and Base errors are preserved. Concurrent calls
// are safe when Base is safe.
func (s PhoneOTPMFAConfirmedTOTPIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := (TOTPFactorMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	var previous migrations.Version
	var authority, totp bool
	for _, old := range history[:len(history)-1] {
		if old.Version() <= previous {
			return nil, invalidAuthority()
		}
		previous = old.Version()
		switch old.Name() {
		case "identity_mfa_factor_authorities":
			if authority || totp || old.UpSQL() != authoritySQL || old.DownSQL() != "" || old.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalidAuthority()
			}
			authority = true
		case "identity_mfa_totp_factors":
			if !authority || totp || old.UpSQL() != totpFactorSQL || old.DownSQL() != "" || old.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalidAuthority()
			}
			totp = true
		case "identity_mfa_phone_otp_confirmed_totp_index":
			return nil, invalidAuthority()
		}
	}
	if !authority || !totp {
		return nil, invalidAuthority()
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_phone_otp_confirmed_totp_index", migrations.TransactionModeNone, phoneOTPMFAConfirmedTOTPIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	history[len(history)-1] = step
	return history, nil
}

// Match the native reader's eligibility predicate exactly: the existing full
// subject index still visits revoked history on a no-match lookup. factor_id is
// a key rather than INCLUDE so the result needs no secret/payload index column.
// Nonuniqueness preserves the existing ability to retain multiple TOTP factors.
const phoneOTPMFAConfirmedTOTPIndexSQL = `CREATE INDEX CONCURRENTLY mfa_confirmed_totp_by_user ON identity_mfa.totp_factors(tenant_id,user_id,factor_id) WHERE state=2 AND confirmed_at IS NOT NULL AND encrypted_secret IS NOT NULL;`
