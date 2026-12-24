package passwordpostgres

import (
	"context"
	"fmt"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identity/mfa"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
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

// PrepareSecurityKeyEnrollment adapts Prepare to the native security-key
// enrollment owner's primary port for a new options command and its pending
// factor. It authenticates the original bearer, the exact signed proof and
// the synchronizer; nothing is consumed here.
func (s *SecurityKeyEnrollmentPrimarySource) PrepareSecurityKeyEnrollment(ctx context.Context, r mfapg.SecurityKeyOptionsRequest, command identity.CommandID, factor string) (mfapg.SecurityKeyEnrollmentPrimary, error) {
	admission, err := s.Prepare(ctx, securityKeyEnablePrimaryRequest(r, command, factor))
	if err != nil {
		return nil, err
	}
	return admission, nil
}

// RestoreSecurityKeyEnrollment adapts Restore for a retry of the original
// options command: the request's current bearer, proof and synchronizer must
// still match the retained snapshot.
func (s *SecurityKeyEnrollmentPrimarySource) RestoreSecurityKeyEnrollment(ctx context.Context, r mfapg.SecurityKeyOptionsRequest, command identity.CommandID, factor string, snapshot []byte) (mfapg.SecurityKeyEnrollmentPrimary, error) {
	admission, err := s.Restore(ctx, securityKeyEnablePrimaryRequest(r, command, factor), snapshot)
	if err != nil {
		return nil, err
	}
	// Restore is IO-free; a retry also discloses the original command's
	// outcome, so the original session must still be current.
	if err := s.requireCurrentSession(ctx, r.TenantID, r.Session, admission); err != nil {
		return nil, err
	}
	return admission, nil
}

// AuthenticateSecurityKeySession implements the enrollment owner's verify
// gate: the bearer must resolve in the session store to the user's current
// unrevoked session, and the synchronizer must pass that session's CSRF
// check. It returns the session ID and version for the owner to compare with
// the original command's.
func (s *SecurityKeyEnrollmentPrimarySource) AuthenticateSecurityKeySession(ctx context.Context, tenant identity.TenantID, bearer bearerauth.BearerCredential, csrf session.CSRFToken, user identity.UserID) (string, uint64, error) {
	if s == nil || s.primary == nil || csrf == (session.CSRFToken{}) {
		return "", 0, password.ErrPasswordWork
	}
	bounded, cancel := context.WithTimeout(ctx, s.primary.source.c.Repository.MaximumDuration)
	defer cancel()
	current, err := s.primary.source.lookup(bounded, tenant, bearer)
	if err != nil {
		return "", 0, err
	}
	b, err := current.Bindings()
	if err != nil || b.TenantID != tenant || b.UserID != user {
		return "", 0, identity.ForbiddenError{}
	}
	state, err := current.CSRFState().Bindings()
	if err != nil {
		return "", 0, identity.ForbiddenError{}
	}
	var key session.CSRFKey
	for _, candidate := range s.primary.csrfKeys {
		if candidate.Version() == state.KeyVersion {
			key = candidate
			break
		}
	}
	if key.Version() == 0 || current.CSRFState().Check(session.CSRFBinding{TenantID: b.TenantID, SessionID: b.SessionID, SessionVersion: b.Version}, csrf, key) != nil {
		return "", 0, identity.ForbiddenError{}
	}
	return b.SessionID, b.Version, nil
}

// requireCurrentSession looks the bearer up in the session store and requires
// it to be the admission's original session at its original version.
func (s *SecurityKeyEnrollmentPrimarySource) requireCurrentSession(ctx context.Context, tenant identity.TenantID, bearer bearerauth.BearerCredential, admission MFAEnableAdmission) error {
	original, err := admission.Original()
	if err != nil {
		return err
	}
	want, err := original.Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	bounded, cancel := context.WithTimeout(ctx, s.primary.source.c.Repository.MaximumDuration)
	defer cancel()
	current, err := s.primary.source.lookup(bounded, tenant, bearer)
	if err != nil {
		return err
	}
	got, err := current.Bindings()
	if err != nil || got.TenantID != want.TenantID || got.UserID != want.UserID || got.SessionID != want.SessionID || got.Version != want.Version {
		return identity.ForbiddenError{}
	}
	return nil
}

// RestoreSecurityKeyActivation adapts RestoreForActivation for the verify
// command id that confirms the pending factor created by the options command
// parent, from that command's retained snapshot.
func (s *SecurityKeyEnrollmentPrimarySource) RestoreSecurityKeyActivation(ctx context.Context, r mfapg.SecurityKeyVerifyRequest, id, parent identity.CommandID, factor string, snapshot []byte) (mfapg.SecurityKeyActivationPrimary, error) {
	admission, err := s.RestoreForActivation(ctx, SecurityKeyActivationPrimaryRequest{TenantID: r.TenantID, CommandID: id, FactorID: factor, Session: r.Session, CSRFToken: r.CSRFToken, Caller: r.Caller, Origin: r.Origin, Network: r.Network}, parent, snapshot)
	if err != nil {
		return nil, err
	}
	return admission, nil
}

func securityKeyEnablePrimaryRequest(r mfapg.SecurityKeyOptionsRequest, command identity.CommandID, factor string) MFAEnablePrimaryRequest {
	return MFAEnablePrimaryRequest{TenantID: r.TenantID, CommandID: command, FactorID: factor, Session: r.Session, Proof: r.Proof, Caller: r.Caller, CSRFToken: r.CSRFToken}
}

var _ mfapg.SecurityKeyEnrollmentPrimarySource = (*SecurityKeyEnrollmentPrimarySource)(nil)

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
