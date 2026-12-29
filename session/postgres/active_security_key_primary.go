package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/session"
)

var (
	_ mfapg.SecurityKeyStepUpPrimarySource       = (*PasswordActiveTOTPPrimarySource)(nil)
	_ mfapg.SecurityKeyFactorUpdatePrimarySource = (*PasswordActiveTOTPPrimarySource)(nil)
	_ mfapg.SecurityKeyDisablePrimarySource      = (*PasswordActiveTOTPPrimarySource)(nil)
)

// PrepareSecurityKeyStepUpOptions authenticates actual current cookie and
// synchronizer custody for the keyed security-key step-up options command
// the request-key owner assigned. It reads no factor and creates no
// challenge; the MFA owner binds the session, action and organization to
// the ceremony and checks current owners again in its Work. A synchronizer
// that does not match the session is a definite proof denial.
func (s *PasswordActiveTOTPPrimarySource) PrepareSecurityKeyStepUpOptions(ctx context.Context, r mfa.SecurityKeyStepUpOptionsRequest, command identity.CommandID) (mfapg.SecurityKeyStepUpPrimary, error) {
	if ctx == nil || s == nil || s.sessions == nil || r.Validate() != nil {
		return nil, session.ErrInvalidSessionCommand
	}
	if _, err := identity.ParseCommandID(string(command)); err != nil {
		return nil, session.ErrInvalidSessionCommand
	}
	p, _, err := s.prepareCurrent(ctx, activeSessionRequest{TenantID: r.TenantID, UserID: identity.UserID(r.Caller.Request.Subject.ID), CommandID: command, OperationID: "identity.mfa.security-key-step-up-options", Session: r.Session, CSRFToken: r.CSRFToken, Definite: true})
	if err != nil {
		return nil, err
	}
	return p, nil
}

// PrepareSecurityKeyStepUpVerify authenticates actual current cookie and
// synchronizer custody for the submitted verify command. It verifies no
// assertion and grants no proof; the MFA owner checks the ceremony scope
// and current owners again in its Work.
func (s *PasswordActiveTOTPPrimarySource) PrepareSecurityKeyStepUpVerify(ctx context.Context, r mfa.SecurityKeyStepUpVerifyRequest) (mfapg.SecurityKeyStepUpPrimary, error) {
	if ctx == nil || s == nil || s.sessions == nil || r.Validate() != nil {
		return nil, session.ErrInvalidSessionCommand
	}
	p, _, err := s.prepareCurrent(ctx, activeSessionRequest{TenantID: r.TenantID, UserID: identity.UserID(r.Caller.Request.Subject.ID), CommandID: r.CommandID, OperationID: "identity.mfa.security-key-step-up-verify", Session: r.Session, CSRFToken: r.CSRFToken})
	if err != nil {
		return nil, err
	}
	return p, nil
}

// PrepareSecurityKeyFactorUpdate authenticates actual current cookie and
// synchronizer custody for the keyed security-key removal command the
// request-key owner assigned. It verifies no factor proof and reads no
// factor; the MFA owner authenticates the proof and checks current owners
// again in its Work. A synchronizer that does not match the session is a
// definite proof denial.
func (s *PasswordActiveTOTPPrimarySource) PrepareSecurityKeyFactorUpdate(ctx context.Context, r mfa.FactorUpdateRequest, command identity.CommandID) (mfapg.SecurityKeyStepUpPrimary, error) {
	if ctx == nil || s == nil || s.sessions == nil || r.Validate() != nil {
		return nil, session.ErrInvalidSessionCommand
	}
	if _, err := identity.ParseCommandID(string(command)); err != nil || r.CommandID != "" && r.CommandID != command {
		return nil, session.ErrInvalidSessionCommand
	}
	p, _, err := s.prepareCurrent(ctx, activeSessionRequest{TenantID: r.TenantID, UserID: identity.UserID(r.Caller.Request.Subject.ID), CommandID: command, OperationID: "identity.mfa.factor-update", Session: r.Session, CSRFToken: r.CSRFToken, Definite: true})
	if err != nil {
		return nil, err
	}
	return p, nil
}

// PrepareSecurityKeyDisable authenticates actual current cookie and
// synchronizer custody for the keyed security-key disable command the
// request-key owner assigned. It verifies no factor proof and reads no
// factor; the MFA owner authenticates the proof and checks current owners
// again in its Work. A synchronizer that does not match the session is a
// definite proof denial.
func (s *PasswordActiveTOTPPrimarySource) PrepareSecurityKeyDisable(ctx context.Context, r mfa.DisableRequest, command identity.CommandID) (mfapg.SecurityKeyStepUpPrimary, error) {
	if ctx == nil || s == nil || s.sessions == nil || r.Validate() != nil {
		return nil, session.ErrInvalidSessionCommand
	}
	if _, err := identity.ParseCommandID(string(command)); err != nil || r.CommandID != "" && r.CommandID != command {
		return nil, session.ErrInvalidSessionCommand
	}
	p, _, err := s.prepareCurrent(ctx, activeSessionRequest{TenantID: r.TenantID, UserID: identity.UserID(r.Caller.Request.Subject.ID), CommandID: command, OperationID: "identity.mfa.disable", Session: r.Session, CSRFToken: r.CSRFToken, Definite: true})
	if err != nil {
		return nil, err
	}
	return p, nil
}
