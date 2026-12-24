package reference

import (
	"context"
	"errors"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

type sessionSelfRevokeState struct {
	reader             *session.SessionService
	targets            *sessionpg.Repository
	executor           *sessionpg.CookieRevokeOneExecutor
	keys               []session.CSRFKey
	authorize          authorization.Service
	policyID           string
	policyVersion      uint64
	now                func() time.Time
	duration           time.Duration
	rate               *identityhttp.KeyedSecretRateLimiter
	canonicalLifecycle bool
	// mfa admits password MFA sessions (TOTP, OTP, recovery-code and
	// security-key) as callers and targets; the native revoke-one owner
	// fences each session's own factor.
	mfa bool
}

func composeSessionSelfRevoke(c StoreConfiguration, d ReferenceDependencies, reader *session.SessionService, executor *sessionpg.CookieRevokeOneExecutor) (*sessionSelfRevokeState, error) {
	if err := validateCanonicalSessionSelfRevokeSelection(c); err != nil {
		return nil, err
	}
	if c.HTTPSession == nil || !c.HTTPSession.SelfRevoke {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_session_self_revoke"}
	p, h := c.PasswordSignin, c.HTTPSession
	// Trusted-device sessions stay outside this route: their own device
	// authority is not fenced by the self-revoke selection.
	if c.Session == nil || p == nil || p.Native.Transport != password.CookieSignin || p.TrustedDevice != nil || p.TrustedDeviceUse != nil ||
		h.Transport != session.CredentialCookie || !h.SelfDeviceInventory || h.AccountSessions || c.Session.Stateless != nil || executor == nil || reader == nil || len(c.Session.CSRFKeys) == 0 || c.HTTPRate == nil || !c.HTTPRate.AtomicAdmission {
		return nil, invalid
	}
	e := c.Session.Native.Execution
	targets, err := sessionpg.NewRepository(d.PostgreSQL, e.Repository)
	if err != nil {
		return nil, err
	}
	return &sessionSelfRevokeState{mfa: p.MFA != nil, reader: reader, targets: targets, executor: executor, keys: append([]session.CSRFKey(nil), c.Session.CSRFKeys...), authorize: e.Authorization, policyID: e.PolicyID, policyVersion: e.PolicyVersion, now: e.Clock.Now, duration: c.Session.Native.MaximumDuration, canonicalLifecycle: h.CanonicalSelfRevokeLifecycle}, nil
}

// Compose this once before publishing the graph, from its existing shared
// native backend. It introduces no second rate store or counter algorithm.
func (s *sessionSelfRevokeState) configureRate(c StoreConfiguration, rate *httpRateState) error {
	if s == nil {
		return identity.InvalidInputError{Field: "reference_session_self_revoke"}
	}
	selected, err := newSessionSelfRevokeRate(c, rate, s.now)
	if err != nil {
		return err
	}
	s.rate = selected
	return nil
}

func newSessionSelfRevokeRate(c StoreConfiguration, rate *httpRateState, now func() time.Time) (*identityhttp.KeyedSecretRateLimiter, error) {
	if rate == nil || !rate.atomicAdmission || c.HTTPRate == nil {
		return nil, identity.InvalidInputError{Field: "reference_session_self_revoke"}
	}
	return identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: rate.backend, Namespace: c.HTTPRate.Namespace, Key: c.HTTPRate.IdentifierKey, Now: now, MaximumDuration: c.HTTPRate.MaximumDuration})
}

func (s *sessionSelfRevokeState) operation(network identityhttp.NetworkConfig, cookie session.CookiePolicy, origins []identityhttp.Origin, duration time.Duration) (identityhttp.OperationDescriptor, error) {
	attributes, err := cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	config := sessionhttp.SelfRevokeConfig{Network: network, OriginalCookieName: attributes.Name, TrustedOrigins: origins, Rate: s.rate, MaximumDuration: duration}
	if s.canonicalLifecycle {
		return sessionhttp.NewCanonicalSelfRevokeOperation(config, s)
	}
	config.Native = s
	return sessionhttp.NewSelfRevokeOperation(config)
}

// revocableSession admits an ordinary password session, or with MFA
// selected a password-primary MFA session of a selected method.
func (s *sessionSelfRevokeState) revocableSession(record session.Session) bool {
	if ordinaryPasswordRevokeSession(record) {
		return true
	}
	return s.mfa && passwordMFARevokeSession(record)
}

// passwordMFARevokeSession is a password-primary session completed with
// TOTP, OTP, a recovery code or a security key, without organization,
// passkey or trusted-device authority.
func passwordMFARevokeSession(record session.Session) bool {
	spec, err := record.Bindings()
	if err != nil {
		return false
	}
	m, err := record.MFAAuthentication().Bindings()
	if err != nil {
		return false
	}
	vector, err := spec.Authority.Bindings()
	method := m.Method == "totp" || m.Method == "otp" || m.Method == "recovery-code" || m.Method == "security-key"
	return err == nil && method && spec.Authentication.Kind == session.AuthenticationVerified && spec.Authentication.Proof.Method == "password" && vector.Factor.Present && !vector.Organization.Present && !vector.Passkey.Present && record.TrustedDeviceAuthentication() == (session.TrustedDeviceAuthentication{})
}

func ordinaryPasswordRevokeSession(record session.Session) bool {
	spec, err := record.Bindings()
	if err != nil {
		return false
	}
	vector, err := spec.Authority.Bindings()
	return err == nil && spec.Authentication.Kind == session.AuthenticationVerified && spec.Authentication.Proof.Method == "password" && spec.Authentication.Proof.Assurance == authentication.AssuranceSingleFactor && !vector.Organization.Present && !vector.Factor.Present && !vector.Passkey.Present
}

// RevokeWithAdmission orchestrates existing primary/session command owners;
// it owns no transaction, durable journal, authority store or retry mechanism.
func (s *sessionSelfRevokeState) RevokeWithAdmission(ctx context.Context, in sessionhttp.SelfRevokeInput, admit func(context.Context, identity.UserID) error) (sessionhttp.SelfRevokeResult, error) {
	if s == nil || s.canonicalLifecycle || admit == nil {
		return sessionhttp.SelfRevokeResult{}, session.ErrInvalidInput
	}
	return s.revokeAdmitted(ctx, in, func(bounded context.Context, user identity.UserID) (identity.LifecycleEventID, error) {
		return "", admit(bounded, user)
	})
}

func (s *sessionSelfRevokeState) revokeAdmitted(ctx context.Context, in sessionhttp.SelfRevokeInput, admit sessionhttp.CanonicalSelfRevokeAdmission) (out sessionhttp.SelfRevokeResult, err error) {
	entered := false
	defer func() {
		if recover() != nil {
			out.Revoked, out.AlreadyRevoked = false, false
			if entered {
				out.CommitOutcome = identity.CommitOutcomeUnknown
				err = identity.UnknownCommitError{CommandID: out.CommandID}
			} else {
				out = sessionhttp.SelfRevokeResult{}
				err = session.ErrUnavailable
			}
		}
	}()
	if s == nil || ctx == nil || admit == nil || in.Credential.Kind() != session.CredentialCookie || in.ExpectedVersion == 0 || in.ExpectedVersion == ^uint64(0) {
		return out, session.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(in.CommandID)); err != nil {
		return out, session.ErrInvalidInput
	}
	bounded, stop := context.WithTimeout(ctx, s.duration)
	defer stop()
	caller, err := s.reader.Get(bounded, session.GetRequest{TenantID: in.TenantID, Credential: in.Credential})
	if err != nil {
		return out, session.ErrUnavailable
	}
	if !caller.Authenticated || !s.revocableSession(caller.Session) {
		return out, session.ErrUnauthenticated
	}
	source, _ := caller.Session.Bindings()
	now := s.now()
	if caller.ValidateAt(now) != nil {
		return out, session.ErrUnauthenticated
	}
	valid, stopValidity := context.WithTimeout(bounded, caller.ValidUntil().Sub(now))
	defer stopValidity()
	csrfState, err := caller.Session.CSRFState().Bindings()
	if err != nil {
		return out, session.ErrCSRFDenied
	}
	var key session.CSRFKey
	for _, candidate := range s.keys {
		if candidate.Version() == csrfState.KeyVersion {
			key = candidate
			break
		}
	}
	if caller.Session.CSRFState().Check(csrfState.Binding, in.Proof, key) != nil {
		return out, session.ErrCSRFDenied
	}
	// Reject self-targets: exact current transport removal remains signout's
	// responsibility, including its inactive success and cookie-deletion policy.
	if in.SessionID == source.SessionID {
		return out, identity.ForbiddenError{}
	}
	target, err := s.targets.Get(valid, in.TenantID, in.SessionID)
	if errors.Is(err, sessionpg.ErrRecordAbsent) {
		return out, identity.ForbiddenError{}
	}
	if err != nil {
		return out, session.ErrUnavailable
	}
	destination, err := target.Session.Bindings()
	if err != nil || destination.TenantID != source.TenantID || destination.UserID != source.UserID || destination.Audience != source.Audience || !s.revocableSession(target.Session) {
		return out, identity.ForbiddenError{}
	}
	if destination.Version != in.ExpectedVersion {
		return out, identity.ConflictError{}
	}
	decision, err := s.authorize.Decide(valid, authorization.DecisionContext{PolicyRevision: authorization.Revision(s.policyVersion), CorrelationID: string(in.CommandID), Request: authorization.Request{Subject: authorization.Subject{ID: authorization.SubjectID(source.UserID), Kind: authorization.SubjectUser}, Action: authorization.Action(session.RevokeOneOperation().OperationID), Tenant: authorization.TenantID(source.TenantID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(source.UserID)}}})
	if err != nil {
		return out, session.ErrUnavailable
	}
	if decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(s.policyVersion) {
		return out, identity.ForbiddenError{}
	}
	if caller.ValidateAt(s.now()) != nil || valid.Err() != nil {
		return out, session.ErrUnauthenticated
	}
	event, err := admit(valid, source.UserID)
	if err != nil {
		return out, err
	}
	if err := s.validateSelfRevokeEvent(event, in.CommandID); err != nil {
		return out, err
	}
	if caller.ValidateAt(s.now()) != nil || valid.Err() != nil {
		return out, session.ErrUnauthenticated
	}
	// Retained revoked state is observable only after original authentication,
	// exact ownership/version, stored proof, current policy and subject admission.
	// No absent/foreign row is converted into this successful no-op.
	if target.Revoked {
		out.AlreadyRevoked = true
		return out, nil
	}
	if target.FamilyRevoked || target.CurrentFamilyVersion != destination.FamilyVersion {
		return out, identity.ForbiddenError{}
	}
	op := session.RevokeOneOperation()
	if s.canonicalLifecycle {
		op = session.CanonicalRevokeOneOperation()
	}
	binding := identity.CommandBinding{CommandID: in.CommandID, TenantID: source.TenantID, UserID: source.UserID, ActorID: identity.ActorID(source.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, PolicyID: s.policyID, PolicyVersion: s.policyVersion, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: string(in.CommandID), RecordID: destination.SessionID}
	request, err := s.prepareSelfRevokeRequest(caller, target.Session, binding, in.Proof, key, event)
	if err != nil {
		return out, err
	}
	out.CommandID = in.CommandID
	out.Recovery = identity.RecoveryQuery{CommandID: in.CommandID, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID}
	entered = true
	out.CommitOutcome = identity.CommitOutcomeUnknown
	receipt, executionErr := s.executor.ExecuteRevokeOneWithCSRF(valid, request)
	var forbidden identity.ForbiddenError
	if receipt == (identity.CommandResult{}) && executionErr != nil && (errors.As(executionErr, &forbidden) || errors.Is(executionErr, session.ErrCSRFDenied) || errors.Is(executionErr, session.ErrUnauthenticated) || errors.Is(executionErr, session.ErrInvalidInput)) {
		out.CommitOutcome = identity.CommitOutcomeInvalid
		return out, executionErr
	}
	if receipt.Validate() != nil || receipt.Binding != binding || receipt.Feature == nil || receipt.Feature.Operation != op || receipt.Outcome == identity.CommitOutcomeCommitted && (receipt.Feature.BeforeVersion != destination.Version || receipt.Feature.AfterVersion != destination.Version+1) {
		return out, identity.UnknownCommitError{CommandID: in.CommandID}
	}
	out.CommitOutcome, out.RetryAfter = receipt.Outcome, receipt.RetryAfter
	if executionErr != nil || valid.Err() != nil {
		return out, session.ErrUnavailable
	}
	switch receipt.Outcome {
	case identity.CommitOutcomeCommitted:
		out.Revoked = true
		return out, nil
	case identity.CommitOutcomeConflict:
		return out, identity.ConflictError{CommandID: in.CommandID}
	case identity.CommitOutcomeInProgress:
		return out, identity.InProgressError{CommandID: in.CommandID, RetryAfter: receipt.RetryAfter}
	case identity.CommitOutcomeInvalid, identity.CommitOutcomeNotCommitted, identity.CommitOutcomeUnknown:
		return out, session.ErrUnavailable
	default:
		return out, session.ErrUnavailable
	}
}
