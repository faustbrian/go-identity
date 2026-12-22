package passwordpostgres

import (
	"context"
	"fmt"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identity/mfa"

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

// SecurityKeyActivationPrimaryRequest is the browser's registration verify
// request for a pending security key: the verify command, the original session
// bearer and synchronizer, and the caller. It grants nothing by itself.
type SecurityKeyActivationPrimaryRequest struct {
	TenantID  identity.TenantID
	CommandID identity.CommandID
	FactorID  string
	Session   bearerauth.BearerCredential
	CSRFToken session.CSRFToken
	Caller    authorization.DecisionContext
	Origin    string
	Network   string
}

// RestoreForActivation authenticates the retained pending-enrollment
// provenance for the security-key registration verify command that confirms
// that factor: wire is the enrollment command's retained primary snapshot and
// parent its committed command, which must have consumed the exact signed
// security-key action proof. The original session bearer and synchronizer must
// match. The returned custody implements the MFA activation primary port:
// Command frames a session-bound command, Admit fences current directory,
// credential, authorization, session, CSRF and the consumed parent proof in
// protected Apply, and Check repeats the fences and original freshness in the
// final Check. Nothing is consumed or renewed, and no IO runs here.
func (s *SecurityKeyEnrollmentPrimarySource) RestoreForActivation(ctx context.Context, r SecurityKeyActivationPrimaryRequest, parent identity.CommandID, wire []byte) (MFAEnableAdmission, error) {
	if s == nil || s.primary == nil || r.CSRFToken == (session.CSRFToken{}) || r.FactorID == "" {
		return MFAEnableAdmission{}, password.ErrPasswordWork
	}
	input := mfa.TotpUriRequest{TenantID: r.TenantID, EnrollmentID: mfa.EnrollmentID(r.FactorID), CommandID: r.CommandID, Session: r.Session, CSRFToken: r.CSRFToken, Caller: r.Caller, Origin: r.Origin, Network: r.Network}
	base, err := s.primary.restoreEnrollmentManagement(ctx, input, parent, 1, wire, false)
	if err != nil {
		return MFAEnableAdmission{}, err
	}
	a, ok := base.(MFAEnableAdmission)
	if !ok || a.custody == nil {
		return MFAEnableAdmission{}, identity.ForbiddenError{}
	}
	c := a.custody()
	if c.uri == nil || c.source == nil || c.source.enrollment != mfaPrimarySecurityKey {
		return MFAEnableAdmission{}, identity.ForbiddenError{}
	}
	u := *c.uri
	u.securityKeyActivation = true
	c.uri = &u
	return MFAEnableAdmission{custody: func() mfaEnablePrimaryCustody { return c }}, nil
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
