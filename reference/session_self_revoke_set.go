package reference

import (
	"context"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// HTTPSessionRevokeSetConfiguration independently enables each ordinary
// password-cookie operation. MaximumSessions is the native all-or-nothing
// bound (1..100000). Keep Session.RevokeSetHistory after disabling the routes.
type HTTPSessionRevokeSetConfiguration struct {
	RevokeOther     bool
	RevokeAll       bool
	MaximumSessions uint32
}

type sessionSelfRevokeSetState struct {
	config        HTTPSessionRevokeSetConfiguration
	reader        *session.SessionService
	owner         *session.CookieSetRevocationService
	keys          []session.CSRFKey
	authorize     authorization.Service
	policyID      string
	policyVersion uint64
	now           func() time.Time
	duration      time.Duration
	// mfa admits password MFA callers; the native set owner fences each
	// caller's recorded factor.
	mfa bool
	// enterprise names the selected enterprise sign-in methods (sso-oidc,
	// sso-oauth2, sso-saml) whose callers the native set owner admits
	// through their original enterprise authority.
	enterprise map[string]bool
}

func (e sessionSetEnterprise) methods() map[string]bool {
	out := map[string]bool{}
	if e.oidc != nil {
		out["sso-oidc"] = true
	}
	if e.oauth2 != nil {
		out["sso-oauth2"] = true
	}
	if e.saml != nil {
		out["sso-saml"] = true
	}
	return out
}

// enterpriseRevokeSetSession reports a verified, organization-bound session
// of a selected enterprise sign-in method, without passkey or trusted-device
// authority. The native set owner fences its original enterprise
// credential, factor generation and organization.
func enterpriseRevokeSetSession(record session.Session, selected map[string]bool) bool {
	spec, err := record.Bindings()
	if err != nil {
		return false
	}
	vector, err := spec.Authority.Bindings()
	return err == nil && spec.Authentication.Kind == session.AuthenticationVerified && selected[spec.Authentication.Proof.Method] && vector.Organization.Present && !vector.Passkey.Present && record.TrustedDeviceAuthentication() == (session.TrustedDeviceAuthentication{})
}

// sessionSetEnterprise is the enterprise session admissions the session
// reader and revoke-one already select; the set routes admit the same
// enterprise callers.
type sessionSetEnterprise struct {
	oidc   *sessionpg.SSOOIDCSessionAdmission
	oauth2 *sessionpg.SSOOAuth2SessionAdmission
	saml   *sessionpg.SSOSAMLSessionAdmission
}

func composeSessionSelfRevokeSet(c StoreConfiguration, d ReferenceDependencies, reader *session.SessionService, enterprise sessionSetEnterprise) (*sessionSelfRevokeSetState, error) {
	if c.HTTPSession == nil || c.HTTPSession.SelfRevokeSet == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_session_self_revoke_set"}
	profile := *c.HTTPSession.SelfRevokeSet
	if !profile.RevokeOther && !profile.RevokeAll {
		return nil, invalid
	}
	h, p, native := c.HTTPSession, c.PasswordSignin, c.Session
	if native == nil || reader == nil || !native.RevokeSetHistory || len(native.CSRFKeys) == 0 || native.Stateless != nil || c.HTTPRate == nil || !c.HTTPRate.AtomicAdmission {
		return nil, invalid
	}
	if h.Transport != session.CredentialCookie || h.AccountSessions || p == nil || p.Native.Transport != password.CookieSignin {
		return nil, invalid
	}
	// Trusted-device sessions stay outside the set routes: their device
	// authority is not fenced by this selection.
	if p.TrustedDevice != nil || p.TrustedDeviceUse != nil {
		return nil, invalid
	}
	var mfaPassword *sessionpg.IdentifierAdmissionConfig
	if p.MFA != nil {
		profile := p.Native.Profile
		mfaPassword = &profile
	}
	if p.Native.Issuance.Cookie != native.Native.Cookie {
		return nil, invalid
	}
	execution := native.Native.Execution
	setConfig := sessionpg.RevokeSetExecutorConfig{Execution: execution, Sessions: reader, MFAPassword: mfaPassword, SSOOIDC: enterprise.oidc}
	var executor *sessionpg.CookieRevokeSetExecutor
	var err error
	switch {
	case enterprise.saml != nil:
		executor, err = sessionpg.NewCookieRevokeSetExecutorWithSSOSAML(d.PostgreSQL, setConfig, native.CSRFKeys, *enterprise.saml, enterprise.oauth2)
	case enterprise.oauth2 != nil:
		executor, err = sessionpg.NewCookieRevokeSetExecutorWithSSOOAuth2(d.PostgreSQL, setConfig, native.CSRFKeys, *enterprise.oauth2)
	default:
		executor, err = sessionpg.NewCookieRevokeSetExecutor(d.PostgreSQL, setConfig, native.CSRFKeys)
	}
	if err != nil {
		return nil, err
	}
	base, err := session.NewSetRevocationService(reader, executor, session.SetRevocationConfig{
		PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion,
		MaximumSessions: profile.MaximumSessions, MaximumDuration: native.Native.MaximumDuration,
	})
	if err != nil {
		return nil, err
	}
	owner, err := session.NewCookieSetRevocationService(base, native.CSRFKeys)
	if err != nil {
		return nil, err
	}
	return &sessionSelfRevokeSetState{
		mfa: mfaPassword != nil, enterprise: enterprise.methods(), config: profile, reader: reader, owner: owner, keys: append([]session.CSRFKey(nil), native.CSRFKeys...),
		authorize: execution.Authorization, policyID: execution.PolicyID, policyVersion: execution.PolicyVersion,
		now: execution.Clock.Now, duration: native.Native.MaximumDuration,
	}, nil
}

func (s *sessionSelfRevokeSetState) operations(network identityhttp.NetworkConfig, cookie session.CookiePolicy, csrfCookie *session.CSRFCookiePolicy, origins []identityhttp.Origin, rate *identityhttp.KeyedSecretRateLimiter) ([]identityhttp.OperationDescriptor, error) {
	c := sessionhttp.SelfRevokeSetConfig{Network: network, Cookie: cookie, CSRFCookie: csrfCookie, TrustedOrigins: origins, Native: s, Rate: rate, MaximumDuration: s.duration}
	var ops []identityhttp.OperationDescriptor
	if s.config.RevokeOther {
		op, err := sessionhttp.NewSelfRevokeOtherOperation(c)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	if s.config.RevokeAll {
		op, err := sessionhttp.NewSelfRevokeAllOperation(c)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	return ops, nil
}

func (s *sessionSelfRevokeSetState) RevokeSetWithAdmission(ctx context.Context, in sessionhttp.SelfRevokeSetInput, admit func(context.Context, identity.UserID) error) (session.RevokeSetResult, error) {
	if s == nil || ctx == nil || admit == nil || in.Credential.Kind() != session.CredentialCookie {
		return session.RevokeSetResult{}, session.ErrInvalidInput
	}
	op := session.RevokeOtherOperation()
	var all bool
	switch in.OperationID {
	case session.RevokeOtherOperation().OperationID:
		if !s.config.RevokeOther || in.IncludeCurrent || in.ExpectedSubjectVersion != 0 {
			return session.RevokeSetResult{}, session.ErrInvalidInput
		}
	case session.RevokeAllOperation().OperationID:
		if !s.config.RevokeAll || in.ExpectedSubjectVersion == 0 {
			return session.RevokeSetResult{}, session.ErrInvalidInput
		}
		all = true
		op = session.RevokeAllOperation()
	default:
		return session.RevokeSetResult{}, session.ErrInvalidInput
	}
	bounded, stop := context.WithTimeout(ctx, s.duration)
	defer stop()
	caller, err := s.reader.Get(bounded, session.GetRequest{TenantID: in.TenantID, Credential: in.Credential})
	if err != nil {
		return session.RevokeSetResult{}, session.ErrUnavailable
	}
	now := s.now()
	if !caller.Authenticated || caller.ValidateAt(now) != nil || !ordinaryPasswordRevokeSession(caller.Session) && !(s.mfa && passwordMFARevokeSession(caller.Session)) && !enterpriseRevokeSetSession(caller.Session, s.enterprise) {
		return session.RevokeSetResult{}, session.ErrUnauthenticated
	}
	source, err := caller.Session.Bindings()
	if err != nil || source.SessionID != in.CurrentSessionID {
		return session.RevokeSetResult{}, identity.ForbiddenError{}
	}
	csrf := caller.Session.CSRFState()
	metadata, err := csrf.Bindings()
	if err != nil {
		return session.RevokeSetResult{}, session.ErrCSRFDenied
	}
	var selected session.CSRFKey
	for _, key := range s.keys {
		if key.Version() == metadata.KeyVersion {
			selected = key
			break
		}
	}
	binding := identity.CommandBinding{
		CommandID: in.CommandID, CorrelationID: string(in.CommandID), TenantID: source.TenantID,
		UserID: source.UserID, ActorID: identity.ActorID(source.UserID), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: s.policyID, PolicyVersion: s.policyVersion, RecordID: source.SessionID,
	}
	var command session.SessionCommand
	if all {
		command, err = session.NewRevokeAllCommand(binding, caller.Session, in.IncludeCurrent, s.config.MaximumSessions)
	} else {
		command, err = session.NewRevokeOtherCommand(binding, caller.Session, s.config.MaximumSessions)
	}
	if err != nil {
		return session.RevokeSetResult{}, err
	}
	prepared, err := s.reader.PrepareRevokeSetWithCSRF(caller, command, in.Proof, selected)
	if err != nil {
		return session.RevokeSetResult{}, err
	}
	if all {
		authority, err := source.Authority.Bindings()
		if err != nil || authority.User.Version != in.ExpectedSubjectVersion {
			return session.RevokeSetResult{}, identity.ConflictError{}
		}
	}

	// The native service reauthenticates the same immutable cookie and repeats
	// the stored synchronizer check in Work; its reread cannot renew the
	// original authority or freshness deadline across charged HTTP admission.
	valid, cancel := context.WithTimeout(bounded, prepared.ValidUntil().Sub(s.now()))
	defer cancel()
	if err := valid.Err(); err != nil {
		return session.RevokeSetResult{}, session.ErrUnavailable
	}
	revision := authorization.Revision(s.policyVersion)
	decision, err := s.authorize.Decide(valid, authorization.DecisionContext{
		PolicyRevision: revision, CorrelationID: binding.CorrelationID,
		Request: authorization.Request{
			Subject: authorization.Subject{ID: authorization.SubjectID(binding.ActorID), Kind: binding.ActorKind},
			Action:  authorization.Action(binding.OperationID), Tenant: authorization.TenantID(binding.TenantID),
			Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(binding.UserID)},
		},
	})
	if err != nil {
		return session.RevokeSetResult{}, session.ErrUnavailable
	}
	if decision.Outcome != authorization.Allow || decision.Revision != revision {
		return session.RevokeSetResult{}, identity.ForbiddenError{}
	}
	if err := prepared.Validate(s.reader, s.now()); err != nil {
		return session.RevokeSetResult{}, err
	}
	if err := admit(valid, source.UserID); err != nil {
		return session.RevokeSetResult{}, err
	}
	if err := prepared.Validate(s.reader, s.now()); err != nil {
		return session.RevokeSetResult{}, err
	}
	if valid.Err() != nil {
		return session.RevokeSetResult{}, session.ErrUnavailable
	}

	var result session.RevokeSetResult
	if all {
		result, err = s.owner.RevokeAll(valid, session.RevokeAllInput{
			TenantID: in.TenantID, Credential: in.Credential, CommandID: in.CommandID, CorrelationID: string(in.CommandID),
			IncludeCurrent: in.IncludeCurrent, ExpectedSubjectVersion: in.ExpectedSubjectVersion,
		}, in.Proof)
	} else {
		result, err = s.owner.RevokeOther(valid, session.RevokeOtherInput{
			TenantID: in.TenantID, Credential: in.Credential, CommandID: in.CommandID, CorrelationID: string(in.CommandID),
		}, in.Proof)
	}
	// Pre-admission refusals can carry a candidate ID, but have no command
	// to recover. Never advertise that ID as a settled/recoverable operation.
	if result.Recovery.CommandID == "" {
		return session.RevokeSetResult{}, err
	}
	return result, err
}
