package passwordpostgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

const securityKeyEnrollmentAction = "identity.mfa.security-key-register-options"

// The closed enrollment selector is immutable startup composition, never a
// client-selected operation or an arbitrary signed-action/schema override.
type mfaPrimaryEnrollment uint8

const (
	mfaPrimaryEnable mfaPrimaryEnrollment = iota
	mfaPrimarySecurityKey
)

func (p mfaPrimaryEnrollment) operation() identity.FeatureOperation {
	switch p {
	case mfaPrimaryEnable:
		return mfaEnableOperation()
	case mfaPrimarySecurityKey:
		return identity.FeatureOperation{Owner: "identity/mfa", OperationID: securityKeyEnrollmentAction, SchemaID: "mfa-security-key-register-options", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	default:
		return identity.FeatureOperation{}
	}
}

// SecurityKeyEnrollmentPrimarySource borrows the original password owner for
// cookie-only second-factor registration options. It neither admits a primary
// passkey nor implements ordinary TOTP/OTP enrollment/management ports. Copies
// share immutable composition; the caller owns the borrowed pool's lifetime.
type SecurityKeyEnrollmentPrimarySource struct{ primary *MFAEnablePrimarySource }

// NewSecurityKeyEnrollmentPrimarySource requires the exact signed action
// identity.mfa.security-key-register-options in the existing password owner's
// startup target allowlist and 1..4 retained synchronizer keys. An enable proof
// cannot be retargeted. Install SecurityKeyReauthenticationMigrationSource before
// protected consumption. Configuration performs no IO or authorization.
func NewSecurityKeyEnrollmentPrimarySource(source *ReauthenticationService, c MFAEnablePrimaryConfig, keys []session.CSRFKey) (*SecurityKeyEnrollmentPrimarySource, error) {
	primary, err := newMFAEnrollmentPrimarySource(source, c, mfaPrimarySecurityKey)
	if err != nil {
		return nil, err
	}
	primary, err = NewCookieMFAEnablePrimarySource(primary, keys)
	if err != nil {
		return nil, err
	}
	return &SecurityKeyEnrollmentPrimarySource{primary: primary}, nil
}

// Prepare authenticates original bearer, exact signed proof and synchronizer
// through the existing password owner. Returned custody still needs protected
// Admit/Consume and final Check under the original registered MFA participant.
// It generates no challenge, consumes no proof and creates no factor/session.
func (s *SecurityKeyEnrollmentPrimarySource) Prepare(ctx context.Context, r MFAEnablePrimaryRequest) (MFAEnableAdmission, error) {
	if s == nil || s.primary == nil || r.CSRFToken == (session.CSRFToken{}) {
		return MFAEnableAdmission{}, password.ErrPasswordWork
	}
	return s.primary.Prepare(ctx, r)
}

// Restore accepts only the native owner's authenticated encrypted preparation.
// Naked snapshots are not permission. Original record comparison, one-use,
// current primary/session/CSRF gates and unchanged deadlines remain mandatory.
// No proof is re-signed, retargeted or renewed and no database IO runs here.
func (s *SecurityKeyEnrollmentPrimarySource) Restore(ctx context.Context, r MFAEnablePrimaryRequest, wire []byte) (MFAEnableAdmission, error) {
	if s == nil || s.primary == nil || r.CSRFToken == (session.CSRFToken{}) {
		return MFAEnableAdmission{}, password.ErrPasswordWork
	}
	return s.primary.Restore(ctx, r, wire)
}

// Format prevents diagnostics from traversing source custody.
func (SecurityKeyEnrollmentPrimarySource) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.SecurityKeyEnrollmentPrimarySource(redacted)"))
}

// MarshalJSON denies implicit runtime export.
func (SecurityKeyEnrollmentPrimarySource) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}

// MarshalText denies implicit runtime export.
func (SecurityKeyEnrollmentPrimarySource) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
