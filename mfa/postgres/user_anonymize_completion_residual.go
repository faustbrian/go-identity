package mfapostgres

import (
	"context"
	"strings"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// userAnonymizeMFAStorage records which MFA material storage is installed. An
// absent table holds no material of its kind. Trusted devices without their
// erasure column hold material that no eraser can remove.
type userAnonymizeMFAStorage struct {
	totp, otp, totpVerifications, otpVerifications, recovery bool
	securityKeyVerifications                                 bool
	trustedDevices, trustedDeviceErasure, continuations      bool
	securityKeys, totpReveal, commandOutputs                 bool
	requestMappings, requestInputs                           bool
}

func readUserAnonymizeMFAStorage(ctx context.Context, tx pgx.Tx) (userAnonymizeMFAStorage, error) {
	var s userAnonymizeMFAStorage
	err := tx.QueryRow(ctx, userAnonymizeMFAStorageSQL).Scan(&s.totp, &s.otp, &s.totpVerifications, &s.otpVerifications, &s.recovery,
		&s.trustedDevices, &s.trustedDeviceErasure, &s.continuations, &s.securityKeys, &s.totpReveal, &s.commandOutputs,
		&s.requestMappings, &s.requestInputs, &s.securityKeyVerifications)
	return s, err
}

// userAnonymizeMFAResidualSQL builds one statement that reports whether any
// installed MFA material kind still has a row the erasers must change. Each
// predicate mirrors its eraser's selection, so a pass means every eraser has
// nothing left, not that a page cursor ran out.
func (s userAnonymizeMFAStorage) residualSQL() (string, error) {
	if s.trustedDevices && !s.trustedDeviceErasure {
		return "", identity.UnavailableError{}
	}
	var checks []string
	if s.totp {
		checks = append(checks, userAnonymizeMFAResidualTOTPSQL)
	}
	if s.otp {
		checks = append(checks, userAnonymizeMFAResidualOTPSQL)
	}
	if s.totpVerifications {
		checks = append(checks, userAnonymizeMFAResidualTOTPVerificationSQL)
	}
	if s.otpVerifications {
		checks = append(checks, userAnonymizeMFAResidualOTPVerificationSQL)
	}
	if s.securityKeyVerifications {
		checks = append(checks, userAnonymizeMFAResidualSecurityKeyVerificationSQL)
	}
	if s.recovery {
		checks = append(checks, userAnonymizeMFAResidualRecoverySQL)
	}
	if s.trustedDevices {
		checks = append(checks, userAnonymizeMFAResidualTrustedDeviceSQL)
	}
	if s.continuations {
		checks = append(checks, userAnonymizeMFAResidualContinuationSQL)
	}
	if s.securityKeys {
		checks = append(checks, userAnonymizeMFAResidualSecurityKeySQL)
	}
	if origins := s.outputOrigins(); len(origins) != 0 {
		checks = append(checks, `EXISTS(SELECT 1 FROM (`+strings.Join(origins, " UNION ALL ")+`) o
 JOIN identity.commands c ON c.tenant_id=$1 AND c.purpose=o.purpose AND c.command_id=o.command_id
 WHERE c.preparation_ciphertext IS NOT NULL AND (c.state='committed' AND o.purpose IN(`+userAnonymizeMFAOutputPurposesSQL+`)
 OR c.purpose='identity.mfa.enable' AND c.state IN ('aborted','pending')))`)
	}
	if s.requestInputs {
		checks = append(checks, userAnonymizeMFAResidualRequestInputSQL)
	}
	if len(checks) == 0 {
		return `SELECT false`, nil
	}
	return `SELECT ` + strings.Join(checks, "\n OR "), nil
}

// outputOrigins lists the command references the MFA output erasers traverse.
func (s userAnonymizeMFAStorage) outputOrigins() []string {
	if !s.commandOutputs {
		return nil
	}
	var origins []string
	if s.totp {
		origins = append(origins, `SELECT created_command_id AS command_id,created_purpose AS purpose FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2`)
	}
	if s.totpReveal {
		origins = append(origins, `SELECT reveal_command_id AS command_id,reveal_purpose AS purpose FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND reveal_command_id IS NOT NULL`)
	}
	if s.otp {
		origins = append(origins, `SELECT created_command_id AS command_id,created_purpose AS purpose FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2`)
	}
	if s.recovery {
		origins = append(origins, `SELECT created_command_id AS command_id,created_purpose AS purpose FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2`)
	}
	if s.totpVerifications {
		origins = append(origins, `SELECT command_id,purpose FROM identity_mfa.factor_verifications WHERE tenant_id=$1 AND user_id=$2`)
	}
	if s.otpVerifications {
		origins = append(origins, `SELECT command_id,purpose FROM identity_mfa.otp_factor_verifications WHERE tenant_id=$1 AND user_id=$2`)
	}
	if s.requestMappings {
		// Keyed commands without a native origin, such as aborted enrollments
		// and OTP sends, are found on the subject's own mappings.
		origins = append(origins, `SELECT m.command_id AS command_id,m.route_id AS purpose FROM identity.request_key_mappings m JOIN identity.request_key_namespaces n USING(namespace)
 WHERE m.tenant_id=$1 AND m.actor_id=$2 AND m.actor_kind='user' AND m.method='POST' AND m.route_id IN(`+userAnonymizeMFAOutputPurposesSQL+`)`)
	}
	return origins
}

func userAnonymizeMFAMaterialRemains(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (bool, error) {
	storage, err := readUserAnonymizeMFAStorage(ctx, tx)
	if err != nil {
		return false, userAnonymizeMFACompletionFailure(ctx)
	}
	sql, err := storage.residualSQL()
	if err != nil {
		return false, err
	}
	var remaining bool
	if err := tx.QueryRow(ctx, sql, string(scope.TenantID), string(scope.UserID)).Scan(&remaining); err != nil {
		return false, userAnonymizeMFACompletionFailure(ctx)
	}
	return remaining, nil
}

const userAnonymizeMFAStorageSQL = `SELECT pg_catalog.to_regclass('identity_mfa.totp_factors') IS NOT NULL,
 pg_catalog.to_regclass('identity_mfa.otp_factors') IS NOT NULL,
 pg_catalog.to_regclass('identity_mfa.factor_verifications') IS NOT NULL,
 pg_catalog.to_regclass('identity_mfa.otp_factor_verifications') IS NOT NULL,
 pg_catalog.to_regclass('identity_mfa.recovery_sets') IS NOT NULL,
 pg_catalog.to_regclass('identity_mfa.trusted_devices') IS NOT NULL,
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass('identity_mfa.trusted_devices') AND attname='payload_erased_generation' AND NOT attisdropped),
 pg_catalog.to_regclass('identity_mfa.continuations') IS NOT NULL,
 pg_catalog.to_regclass('identity_mfa.security_key_enrollments') IS NOT NULL,
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass('identity_mfa.totp_factors') AND attname='reveal_command_id' AND NOT attisdropped),
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass('identity.commands') AND attname='preparation_ciphertext' AND NOT attisdropped),
 pg_catalog.to_regclass('identity.request_key_mappings') IS NOT NULL,
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=pg_catalog.to_regclass('identity.request_key_mappings') AND attname='request_preparation_ciphertext' AND NOT attisdropped),
 pg_catalog.to_regclass('identity_mfa.security_key_factor_verifications') IS NOT NULL`

// The management label is optional storage, so it is read through the row's
// JSON shape: an absent column holds no label.
const userAnonymizeMFAResidualTOTPSQL = `EXISTS(SELECT 1 FROM identity_mfa.totp_factors t WHERE t.tenant_id=$1 AND t.user_id=$2
 AND (` + userAnonymizeTOTPFactorMaterialSQL + ` OR COALESCE(pg_catalog.to_jsonb(t)->>'label','')<>''))`

const userAnonymizeMFAResidualOTPSQL = `EXISTS(SELECT 1 FROM identity_mfa.otp_factors t WHERE t.tenant_id=$1 AND t.user_id=$2
 AND (` + userAnonymizeOTPFactorMaterialSQL + ` OR COALESCE(pg_catalog.to_jsonb(t)->>'label','')<>''))`

const userAnonymizeMFAResidualTOTPVerificationSQL = `EXISTS(SELECT 1 FROM identity_mfa.factor_verifications WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL)`

const userAnonymizeMFAResidualOTPVerificationSQL = `EXISTS(SELECT 1 FROM identity_mfa.otp_factor_verifications WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL)`

const userAnonymizeMFAResidualSecurityKeyVerificationSQL = `EXISTS(SELECT 1 FROM identity_mfa.security_key_factor_verifications WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL)`

const userAnonymizeMFAResidualRecoverySQL = `EXISTS(SELECT 1 FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2 AND state<>3)
 OR EXISTS(SELECT 1 FROM identity_mfa.recovery_codes c JOIN identity_mfa.recovery_sets s ON s.tenant_id=c.tenant_id AND s.set_id=c.set_id
 WHERE s.tenant_id=$1 AND s.user_id=$2 AND c.digest IS NOT NULL)`

const userAnonymizeMFAResidualTrustedDeviceSQL = `EXISTS(SELECT 1 FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2 AND payload_erased_generation IS NULL)`

const userAnonymizeMFAResidualContinuationSQL = `EXISTS(SELECT 1 FROM identity_mfa.continuations WHERE tenant_id=$1 AND user_id=$2 AND original_scope IS NOT NULL)`

// Confirmed mappings reference their enrollment, so enrollments cover both.
const userAnonymizeMFAResidualSecurityKeySQL = `EXISTS(SELECT 1 FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND user_id=$2)`

// The committed output purposes the kernel MFA output erasers own: enrollment
// (TOTP and OTP), replacement, recovery regeneration, TOTP URI, TOTP step-up,
// and OTP send and verify (active step-up, enrollment send and confirmation).
// Aborted and unattached TOTP enrollments keep output in aborted or expired
// pending identity.mfa.enable commands, which their erasers settle.
const userAnonymizeMFAOutputPurposesSQL = `'identity.mfa.enable','identity.mfa.factor-update','identity.mfa.recovery-regenerate','identity.mfa.totp-uri','identity.mfa.totp-verify','identity.mfa.otp-send','identity.mfa.otp-verify'`

// Every sealed request input on the subject's keyed MFA routes, whatever its
// command's state and whether or not a command row exists yet: a pending
// command keeps its input until it turns terminal and is erased, and a key
// resolved without execution leaves an input with no command at all.
const userAnonymizeMFAResidualRequestInputSQL = `EXISTS(SELECT 1 FROM identity.request_key_mappings m JOIN identity.request_key_namespaces n USING(namespace)
 WHERE m.tenant_id=$1 AND m.actor_id=$2 AND m.actor_kind='user' AND m.method='POST' AND m.route_id IN (` + userAnonymizeMFARequestInputRoutesSQL + `)
 AND m.request_preparation_ciphertext IS NOT NULL)`
