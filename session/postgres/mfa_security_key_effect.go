package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// MFASecurityKeyCompletionEffect persists an original-password session only
// after the verified security-key assertion, the confirmed factor and the
// original continuation completed in this same Work. It owns no transaction,
// verifier, pool, goroutine or callback, and borrows serial native Work.
type MFASecurityKeyCompletionEffect struct{ native *MFATOTPCompletionEffect }

// NewMFAPasswordSecurityKeyCompletionEffect selects the closed password and
// security-key profile without IO, migration, authentication or issuance.
// Install the security-key session record history (schemas 23 and 24) and
// the issuance history first. Assertion verification, the original browser,
// current credential and policy remain the native MFA service's checks.
func NewMFAPasswordSecurityKeyCompletionEffect(c Config, p IdentifierAdmissionConfig) (*MFASecurityKeyCompletionEffect, error) {
	engine, err := NewMFAPasswordTOTPCompletionEffect(c, p)
	if err != nil {
		return nil, err
	}
	if engine.lastLogin != nil {
		return nil, session.ErrInvalidSessionCommand
	}
	return &MFASecurityKeyCompletionEffect{native: engine}, nil
}

// NewMFAPhonePasswordSecurityKeyCompletionEffect selects verified-phone
// password-primary plus a security key. It requires the original
// identity.phone.password-signin browser intent and the verified phone
// recipient in the protected Work; an email or username primary cannot
// substitute. Storage, migrations and ownership follow
// NewMFAPasswordSecurityKeyCompletionEffect.
func NewMFAPhonePasswordSecurityKeyCompletionEffect(c Config, p IdentifierAdmissionConfig) (*MFASecurityKeyCompletionEffect, error) {
	e, err := NewMFAPasswordSecurityKeyCompletionEffect(c, p)
	if err != nil {
		return nil, err
	}
	e.native.phone = true
	return e, nil
}

// NewMFAOAuthSecurityKeyCompletionEffect selects an identity/oauth MFA
// primary completed with a verified security-key assertion. It requires the
// OAuth MFA session record expansion (OAuthMFAMigrationSource, schemas 23
// and 24) after the security-key session record history. Ownership and the
// original provider credential fences follow NewMFAOAuthTOTPCompletionEffect.
func NewMFAOAuthSecurityKeyCompletionEffect(c Config, p IdentifierAdmissionConfig) (*MFASecurityKeyCompletionEffect, error) {
	engine, err := NewMFAOAuthTOTPCompletionEffect(c, p)
	if err != nil {
		return nil, err
	}
	return &MFASecurityKeyCompletionEffect{native: engine}, nil
}

// Apply binds the original primary, continuation, factor and remember policy
// to the recorded security-key completion in this Work. A TOTP, OTP or
// recovery handle cannot substitute for it. Current authority and time fences
// repeat around the writes, and every error rolls back all effects.
func (e *MFASecurityKeyCompletionEffect) Apply(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, recipient kernel.RecipientRecord, completed mfapg.LockedSecurityKeyCompletion) (identity.FeatureReceipt, error) {
	if e == nil || e.native == nil {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	return e.native.applyNativeMFA(ctx, w, owner, command, recipient, "security-key", func(ctx context.Context) (mfa.ContinuationSpec, mfaRecordedFactor, identity.CommandID, error) {
		scope, factor, primary, err := mfapg.RequireRecordedSecurityKeyCompletion(ctx, w, owner, command, completed)
		if err != nil {
			return mfa.ContinuationSpec{}, mfaRecordedFactor{}, "", err
		}
		continuation, err := mfa.NewPartialAuthContinuation(scope)
		if err != nil {
			return mfa.ContinuationSpec{}, mfaRecordedFactor{}, "", session.ErrInvalidSessionCommand
		}
		digest, err := continuation.ScopeDigest()
		if err != nil {
			return mfa.ContinuationSpec{}, mfaRecordedFactor{}, "", session.ErrInvalidSessionCommand
		}
		return scope, mfaRecordedFactor{FactorID: factor.FactorID, EnrollmentVersion: factor.EnrollmentVersion, FactorAuthorityVersion: factor.FactorAuthorityVersion, ScopeDigest: digest}, primary, nil
	})
}

// Check repeats the OAuth selection's fences at commit, after the coordinator
// provisionally finalized the child: directory, the original provider
// credential, policy and the session record. Only an OAuth selection has it;
// a password selection's Check refuses.
func (e *MFASecurityKeyCompletionEffect) Check(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command) error {
	if e == nil || e.native == nil {
		return session.ErrInvalidSessionCommand
	}
	return e.native.Check(ctx, w, owner, command)
}

// Recover votes only from the exact historical security-key issuance
// identity; it never verifies, consumes or redelivers a credential.
func (e *MFASecurityKeyCompletionEffect) Recover(ctx context.Context, w kernel.RecoveryWork, owner kernel.MFACompletionContributor) (kernel.RecoveryStatus, error) {
	if e == nil || e.native == nil {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	return e.native.recoverNativeMFA(ctx, w, owner, "security-key")
}

// Format prevents diagnostic traversal of native configuration.
func (*MFASecurityKeyCompletionEffect) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.MFASecurityKeyCompletionEffect(redacted)"))
}

// MarshalJSON denies implicit configuration export.
func (*MFASecurityKeyCompletionEffect) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit textual configuration export.
func (*MFASecurityKeyCompletionEffect) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func mfaSecurityKeyIssuanceDigest(binding [32]byte, user, id, family string, record []byte) [32]byte {
	return nativeIssuanceDigest("identity-session-mfa-security-key-issuance-v1\x00", binding, user, id, family, record)
}
