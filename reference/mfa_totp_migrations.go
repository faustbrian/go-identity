package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"

	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Completion extends the already selected native histories in owner order. It
// never copies a store or resets old windows/session rows. The verification
// predecessor is required even in graphs that do not expose registration.
func magicLinkTOTPRequiredMigrations(ctx context.Context, catalog []migrationHistory, schema, riskSchema string, verificationFirst bool) ([]migrationHistory, error) {
	hasVerification := false
	for _, history := range catalog {
		if history.namespace == "identity_registration_counters" {
			hasVerification = true
		}
	}
	if !hasVerification {
		steps, err := (riskpg.VerificationCounterMigrationSource{Schema: riskSchema, Version: 1}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: "identity_registration_counters", history: steps, owners: map[migrations.Version]ModuleID{1: "identity/risk/postgres"}})
	}
	hasCounters, hasSession := false, false
	for _, h := range catalog {
		hasCounters = hasCounters || h.namespace == "identity_mfa_counters"
		hasSession = hasSession || h.namespace == "identity_magiclink_mfa_session"
	}
	if !hasCounters {
		steps, err := (riskpg.MFACompletionCounterMigrationSource{Schema: riskSchema, Version: 1}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: "identity_mfa_counters", history: steps, owners: map[migrations.Version]ModuleID{1: "identity/risk/postgres"}})
	}
	if verificationFirst || hasSession {
		return catalog, nil
	}
	profile, err := (sessionpg.MFAMigrationSource{Schema: schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	issuance, err := (sessionpg.MFASigninMigrationSource{Schema: schema, Version: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, migrationHistory{namespace: "identity_magiclink_mfa_session", history: append(profile, issuance...), owners: map[migrations.Version]ModuleID{1: "identity/session/postgres", 2: "identity/session/postgres"}, guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"sessions.session_record_binding_v6", "sessions.session_credential_continuation_v3"}}, {version: 2, schema: schema, constraints: []string{"session_issuances.session_issuances_purpose_v6"}}}})
	return catalog, nil
}

// requireMFACompletionCounters refuses a migration catalog that selects an
// MFA completion owner without the counter history its capability-dimension
// charge needs: TOTP owners identity_mfa_counters, recovery-code completion
// identity_mfa_recovery_counters and secondary-OTP completion
// identity_mfa_otp_counters. Without it every completion attempt fails at
// runtime as unavailable. It runs whenever the catalog is assembled, so
// readiness refuses the graph (schema_unavailable) and migration check, plan,
// apply and schema generation return reference_mfa_completion_counters.
// Trusted-device use is not listed: its counter history is selected with its
// owner, and readiness already requires its capability CHECK directly.
func requireMFACompletionCounters(f *featureState, catalog []migrationHistory) error {
	for _, required := range mfaCompletionCounterHistories(f) {
		if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == required }) {
			return identity.InvalidInputError{Field: "reference_mfa_completion_counters"}
		}
	}
	return nil
}

func mfaCompletionCounterHistories(f *featureState) []string {
	if f == nil {
		return nil
	}
	var required []string
	if composesTOTPCompletion(f) {
		required = append(required, "identity_mfa_counters")
	}
	if f.passwordRecovery != nil || f.socialOAuth != nil && f.socialOAuth.signin != nil && f.socialOAuth.signin.recovery != nil {
		required = append(required, "identity_mfa_recovery_counters")
	}
	if f.passwordOTP != nil {
		required = append(required, "identity_mfa_otp_counters")
	}
	return required
}

func composesTOTPCompletion(f *featureState) bool {
	return f.magicTOTP != nil || f.passwordTOTP != nil || f.verificationTOTP != nil ||
		f.passkey != nil && f.passkey.totp != nil ||
		f.username != nil && f.username.totp != nil ||
		f.phoneSignin != nil && f.phoneSignin.totp != nil ||
		f.phoneOTPSignin != nil && f.phoneOTPSignin.totp != nil ||
		f.socialOAuth != nil && f.socialOAuth.signin != nil && f.socialOAuth.signin.totp != nil
}

// composesContinuationOwner reports whether the graph composes any reader of
// MFA continuation origins: a TOTP, recovery-code or secondary-OTP completion
// (each with its counter history), the security-key completion, or the user
// anonymization continuation-scope sweep, which is selected independently.
func composesContinuationOwner(f *featureState) bool {
	return f != nil && (len(mfaCompletionCounterHistories(f)) != 0 || f.securityKeyCompletion != nil ||
		f.userAnonymization != nil && f.userAnonymization.mfaContinuationScopeSelection != nil)
}
