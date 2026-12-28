package mfapostgres

// FactorProfiles names the optional factor storage a consumer installed. Pass
// the same value to every native MFA owner that fences pending factors: TOTP
// and OTP enrollment (TOTPEnrollmentConfig.Profiles or PersistSelected), the
// security-key enrollment writer and the email-OTP reset fences. Set OTP when
// OTPFactorMigrationSource is installed and SecurityKeys when both
// SecurityKeyEnrollmentMigrationSource and SecurityKeyFactorMigrationSource are
// installed; confirmed keys leave the pending sets. Unselected storage is
// never referenced; selected storage that is absent fails closed. An owner not
// given an installed profile under-counts pending factors against the shared
// budget of eight, so the selection must be identical across owners. The zero
// value selects TOTP only.
type FactorProfiles struct {
	OTP          bool
	SecurityKeys bool
}

// livePendingCountSQL is a scalar expression counting live pending enrollments
// of every selected method for $1 tenant and $2 user at the now expression.
// Callers hold the factor authority lock while reading it.
func (p FactorProfiles) livePendingCountSQL(now string) string {
	sql := `(SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=1 AND enrollment_expires_at>` + now + `)`
	if p.OTP {
		sql += `+(SELECT count(*) FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=1 AND enrollment_expires_at>` + now + `)`
	}
	if p.SecurityKeys {
		sql += `+(SELECT count(*) FROM identity_mfa.security_key_enrollments e WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.expires_at>` + now + ` AND NOT EXISTS(SELECT 1 FROM identity_mfa.security_key_factors f WHERE f.tenant_id=e.tenant_id AND f.factor_id=e.factor_id))`
	}
	return sql
}

// livePendingFactorsExistSQL reports whether any selected method has a live
// pending, unconfirmed enrollment for $1 tenant and $2 user at the database
// clock. An expired pending enrollment can never activate: TOTP activation
// requires enrollment_expires_at>clock_timestamp() (activation.go), OTP
// confirmation refuses at or past ExpiresAt (otp_confirmation_execution.go)
// and security-key activation refuses at or past the enrollment's expires_at
// (security_key_activation.go), so it does not hold back a factor reset.
func (p FactorProfiles) livePendingFactorsExistSQL() string {
	sql := `SELECT EXISTS(SELECT 1 FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=1 AND enrollment_expires_at>clock_timestamp())`
	if p.OTP {
		sql += `
OR EXISTS(SELECT 1 FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=1 AND enrollment_expires_at>clock_timestamp())`
	}
	if p.SecurityKeys {
		sql += `
OR EXISTS(SELECT 1 FROM identity_mfa.security_key_enrollments e WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.expires_at>clock_timestamp() AND NOT EXISTS(SELECT 1 FROM identity_mfa.security_key_factors f WHERE f.tenant_id=e.tenant_id AND f.factor_id=e.factor_id))`
	}
	return sql
}
