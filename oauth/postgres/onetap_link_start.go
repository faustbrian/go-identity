package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth/onetap"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// oneTapLinkCallbackPurpose is the link start's own grant purpose. A sign-in
// grant is never consumed as a link, nor the reverse.
const oneTapLinkCallbackPurpose = "identity.oauth.onetap-link-callback"

// OneTapLinkStartConfig selects the signed-in One Tap link start for the
// generic signed-assertion profile. Session authenticates the original
// first-party single-factor password session, as the RP link start does; its
// Repository must be Start.Session. A user with enrolled MFA is refused.
// CSRFKeys verify that session's synchronizer token. Install the One Tap start
// migrations before use. Linking is callback-only: a redirect (login_uri) POST
// cannot carry the session bearer, so no redirect link profile exists.
type OneTapLinkStartConfig struct {
	Start    OneTapStartConfig
	Session  sessionpg.SessionServiceConfig
	CSRFKeys []session.CSRFKey
}

type oneTapLinkState struct {
	sessions *session.SessionService
	session  sessionpg.SessionServiceConfig
	csrf     []session.CSRFKey
}

// oneTapLinkStart is one request's authenticated original session. It holds
// the borrowed bearer only for the synchronous call.
type oneTapLinkStart struct {
	bearer     auth.BearerCredential
	csrf       session.CSRFToken
	observed   session.Session
	user       identity.UserID
	validUntil time.Time
}

// NewAssertionOneTapLinkStartService freezes a start owner that issues only
// signed-in link flows, each bound to its initiating user. It refuses
// anonymous Start and StartRedirect. It performs no I/O or entropy work.
func NewAssertionOneTapLinkStartService(pool *database.Pool, c OneTapLinkStartConfig) (*OneTapStartService, error) {
	invalid := identity.InvalidInputError{Field: "oauth_onetap_link_configuration"}
	if len(c.CSRFKeys) == 0 || len(c.CSRFKeys) > 4 || c.Session.Repository.Schema != c.Start.Session.Schema ||
		c.Session.Profile.Validate() != nil || c.Session.Profile.GlobalAuthorityID != c.Start.GlobalAuthorityID || len(c.Session.Validation.LookupKeys) == 0 ||
		c.Session.Profile.AuthenticationMethod != "password" || c.Session.Profile.CredentialKind != identity.CredentialPassword || c.Session.Profile.CredentialOwner != "identity/password" {
		return nil, invalid
	}
	start, err := NewAssertionOneTapStartService(pool, c.Start)
	if err != nil {
		return nil, err
	}
	sessions, err := sessionpg.NewSessionService(pool, c.Session)
	if err != nil {
		return nil, invalid
	}
	profile := c.Session.Profile
	if err := start.wrapProfile(func(inner [32]byte) ([32]byte, error) {
		frame, err := json.Marshal(struct {
			Start                                                      [32]byte
			Namespace, Audience, Method, Owner, Profile, SessionSchema string
			Kind                                                       identity.CredentialKind
		}{inner, profile.PolicyNamespace, profile.Audience, profile.AuthenticationMethod, profile.CredentialOwner, "onetap-signed-assertion-link-v1", c.Session.Repository.Schema, profile.CredentialKind})
		if err != nil {
			return [32]byte{}, err
		}
		defer clear(frame)
		return sha256.Sum256(frame), nil
	}); err != nil {
		return nil, invalid
	}
	c.Session.Validation.LookupKeys = slices.Clone(c.Session.Validation.LookupKeys)
	start.link = &oneTapLinkState{sessions: sessions, session: c.Session, csrf: slices.Clone(c.CSRFKeys)}
	p := &oneTapStartPhase{service: start}
	if _, err := start.newSessionIssuer(p); err != nil {
		return nil, invalid
	}
	if _, _, err := start.coordinator(p); err != nil {
		return nil, invalid
	}
	return start, nil
}

// OneTapLinkStartRequest borrows one signed-in browser's original session
// bearer and its CSRF synchronizer token for the synchronous call. Browser is
// the callback-mode prompt or popup start; its Key is the idempotency key.
type OneTapLinkStartRequest struct {
	Browser   onetap.BrowserStartRequest
	Session   auth.BearerCredential
	CSRFToken session.CSRFToken
}

// StartLink authenticates the original fresh session and its CSRF token, then
// commits a One Tap flow and its one-use link grant bound to that session's
// user, with the same keyed admission, risk, audit and lifecycle owners as
// Start. It links nothing: the link callback does, for the same user only. It
// calls no provider endpoint. Unknown commitment is recovered as in Start, by
// replaying the same original keyed request from the same session.
func (s *OneTapStartService) StartLink(ctx context.Context, r OneTapLinkStartRequest) (out OneTapStartResult, err error) {
	if s == nil || s.config == nil || s.link == nil || s.selected.Mode != session.PreAuthProviderCallback || s.credentialProfile != oneTapSignedAssertion || ctx == nil {
		return out, identity.InvalidInputError{Field: "oauth_onetap_link_start"}
	}
	spec, err := r.Browser.Bindings()
	if err != nil {
		return out, identity.InvalidInputError{Field: "oauth_onetap_link_start"}
	}
	c := s.config()
	if spec.TenantID != c.TenantID {
		return out, identity.InvalidInputError{Field: "oauth_onetap_link_start"}
	}
	ctx, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	link, err := s.authenticateLinkSession(ctx, spec.TenantID, r.Session, r.CSRFToken)
	if err != nil {
		return out, err
	}
	return s.start(ctx, spec, link)
}

// authenticateLinkSession reads the bearer's current session and requires the
// same session's CSRF token and freshness. It grants no link authority; the
// protected Work rechecks the frozen session under its owners' locks.
func (s *OneTapStartService) authenticateLinkSession(ctx context.Context, tenant identity.TenantID, bearer auth.BearerCredential, csrf session.CSRFToken) (*oneTapLinkStart, error) {
	token, err := session.ParseToken(bearer.Token())
	if err != nil || csrf == (session.CSRFToken{}) {
		return nil, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return nil, identity.ForbiddenError{}
	}
	observed, err := s.link.sessions.Get(ctx, session.GetRequest{TenantID: tenant, Credential: credential})
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return nil, cause
		}
		return nil, identity.ForbiddenError{}
	}
	now := s.link.session.Validation.Clock.Now()
	if !observed.Authenticated || observed.ValidateAt(now) != nil {
		return nil, identity.ForbiddenError{}
	}
	record, err := observed.Session.Bindings()
	if err != nil || record.TenantID != tenant || record.UserID == "" || !s.linkPossesses(tenant, bearer, csrf, observed.Session) {
		return nil, identity.ForbiddenError{}
	}
	life, err := observed.Session.LifetimeAcross(now)
	if err != nil || !life.Fresh {
		return nil, identity.ForbiddenError{}
	}
	return &oneTapLinkStart{bearer: bearer, csrf: csrf, observed: observed.Session, user: record.UserID, validUntil: observed.ValidUntil().UTC()}, nil
}

// linkPossesses proves the bearer is the original session's own and the CSRF
// token is that session's synchronizer, under any retained key.
func (s *OneTapStartService) linkPossesses(tenant identity.TenantID, bearer auth.BearerCredential, csrf session.CSRFToken, original session.Session) bool {
	if s == nil || s.link == nil {
		return false
	}
	spec, err := original.Bindings()
	if err != nil || spec.TenantID != tenant {
		return false
	}
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		return false
	}
	owned := false
	for _, key := range s.link.session.Validation.LookupKeys {
		digest, err := token.Digest(key, string(tenant))
		if err == nil && digest.KeyVersion == spec.Lookup.KeyVersion && subtle.ConstantTimeCompare(digest.Sum[:], spec.Lookup.Sum[:]) == 1 {
			owned = true
		}
	}
	if !owned {
		return false
	}
	for _, key := range s.link.csrf {
		if original.CSRFState().Check(session.CSRFBinding{TenantID: tenant, SessionID: spec.SessionID, SessionVersion: spec.Version}, csrf, key) == nil {
			return true
		}
	}
	return false
}

func (l *oneTapLinkStart) intentFrame() ([]byte, error) {
	spec, err := l.observed.Bindings()
	if err != nil {
		return nil, identity.ForbiddenError{}
	}
	frame, err := json.Marshal(struct {
		User           identity.UserID
		Session        string
		SessionVersion uint64
	}{l.user, spec.SessionID, spec.Version})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return frame, nil
}

// bindInput makes the start the authenticated user's own: the user is the
// actor and subject, the flow is only the record, and the original session is
// frozen. The deadline never outlives that session.
func (l *oneTapLinkStart) bindInput(input *oneTapStartInput, observed time.Time, factorVersion uint64) error {
	fields, err := sessionpg.OriginalSessionFields(l.observed)
	if err != nil {
		return err
	}
	b := identity.CommandBinding(input.Binding)
	b.AnonymousFlowID, b.UserID, b.ActorID, b.ActorKind = "", l.user, identity.ActorID(l.user), authorization.SubjectUser
	input.Binding, input.Session, input.FactorVersion = rpStoredBinding(b), fields, factorVersion
	if until := l.validUntil.Truncate(time.Microsecond); until.Before(input.ValidUntil) {
		input.ValidUntil = until
	}
	if !input.ValidUntil.After(observed) {
		return identity.ForbiddenError{}
	}
	return nil
}

// restoredInput admits a sealed link input only for the session authenticated
// by this request, so a retry from another session or user cannot replay it.
func (l *oneTapLinkStart) restoredInput(input oneTapStartInput) error {
	b := identity.CommandBinding(input.Binding)
	if b.ActorKind != authorization.SubjectUser || b.UserID != l.user || string(b.ActorID) != string(b.UserID) || b.AnonymousFlowID != "" ||
		len(input.Session) == 0 || len(input.Session) > 128 || input.FactorVersion == 0 || !rpUTCTime(input.ValidUntil) || !input.ValidUntil.After(input.ObservedAt) ||
		input.ValidUntil.After(input.ObservedAt.Add(20*time.Second)) {
		return identity.ForbiddenError{}
	}
	original, err := sessionpg.OriginalSessionFromFields(b.TenantID, b.UserID, input.Session)
	if err != nil {
		return identity.ForbiddenError{}
	}
	frozen, err := original.Bindings()
	current, currentErr := l.observed.Bindings()
	if err != nil || currentErr != nil || frozen.SessionID != current.SessionID {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *oneTapStartPhase) originalSession() (session.Session, error) {
	if p.input == nil || p.link == nil {
		return session.Session{}, identity.ForbiddenError{}
	}
	b := identity.CommandBinding(p.input.Binding)
	return sessionpg.OriginalSessionFromFields(b.TenantID, b.UserID, p.input.Session)
}

// checkLinkSession fences the frozen original session through its live
// directory, credential, user-policy and session owners, and its freshness.
func (p *oneTapStartPhase) checkLinkSession(ctx context.Context, w kernel.Work, command identity.Command, b identity.CommandBinding, now time.Time) error {
	original, err := p.originalSession()
	if err != nil {
		return identity.ForbiddenError{}
	}
	directory, credential, policy, err := sessionpg.OriginalSessionAdmission(p.service.link.session.Profile, original, b)
	if err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveUserAuthorization(ctx, p, policy); err != nil {
		return err
	}
	if err := sessionpg.RequireSession(ctx, w, p.service.link.session.Repository, original); err != nil {
		return err
	}
	if _, err := mfapg.RequireOneTapLinkStartFactors(ctx, w, p, command, p.input.FactorVersion); err != nil {
		return err
	}
	lifetime, err := original.LifetimeAcross(now)
	if err != nil || !lifetime.Fresh {
		return identity.ForbiddenError{}
	}
	return identity.CallerCause(ctx)
}

// requireLinkSubject verifies that the frozen flow commits to the
// authenticated session's own user and this exact flow before it is staged or
// released.
func (p *oneTapStartPhase) requireLinkSubject(record session.PreAuthTransaction) error {
	original, err := p.originalSession()
	if err != nil {
		return identity.ForbiddenError{}
	}
	spec, err := original.Bindings()
	bound, boundErr := record.ProviderBindings()
	b := identity.CommandBinding(p.input.Binding)
	if err != nil || boundErr != nil || spec.UserID != b.UserID || spec.UserID != p.link.user || string(bound.Transaction.Binding.ID) != b.RecordID {
		return identity.ForbiddenError{}
	}
	want := session.OneTapLinkSubjectCommitment(b.TenantID, spec.UserID, bound.Transaction.Binding.ID)
	got := bound.Transaction.Binding.Intent.InitiatingSubject
	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *oneTapStartPhase) stageLinkPreAuth(ctx context.Context, w kernel.Work, command identity.Command, record session.PreAuthTransaction) error {
	if err := p.requireLinkSubject(record); err != nil {
		return err
	}
	return sessionpg.StageOneTapLinkStartPreAuth(ctx, w, p, command, p.service.config().Session, record, p.service.selected)
}

func (p *oneTapStartPhase) purpose() string {
	if p.link != nil {
		return oneTapLinkCallbackPurpose
	}
	return oneTapCallbackPurpose
}

// requestScope keys a link start by its user, never by the service actor, so
// one user's key cannot resolve another user's start.
func (p *oneTapStartPhase) requestScope() (kernel.RequestKeyScope, error) {
	c := p.service.config()
	if p.link == nil {
		return kernel.RequestKeyScope{TenantID: c.TenantID, ActorID: c.Issuance.ActorID, ActorKind: authorization.SubjectServiceAccount, Method: http.MethodPost, RouteID: oneTapStartOperationID}, nil
	}
	if p.link.user == "" {
		return kernel.RequestKeyScope{}, identity.ForbiddenError{}
	}
	return kernel.RequestKeyScope{TenantID: c.TenantID, ActorID: identity.ActorID(p.link.user), ActorKind: authorization.SubjectUser, Method: http.MethodPost, RouteID: oneTapStartOperationID}, nil
}

func (p *oneTapStartPhase) requestCaller() authorization.DecisionContext {
	caller := p.service.caller(oneTapStartOperationID, "identity.request-admission", oneTapStartOperationID)
	if p.link != nil {
		caller.Request.Subject = authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(p.link.user)}
	}
	return caller
}

func (s *OneTapStartService) recoverStartPreAuth(ctx context.Context, w kernel.RecoveryWork, p *oneTapStartPhase) (kernel.RecoveryStatus, error) {
	if s.link != nil {
		return sessionpg.RecoverOneTapLinkStartPreAuth(ctx, w, p, s.config().Session)
	}
	return sessionpg.RecoverOneTapStartPreAuth(ctx, w, p, s.config().Session)
}

func (s *OneTapStartService) recoverOneTapLink(ctx context.Context, q identity.RecoveryQuery) (identity.CommandResult, error) {
	c := s.config()
	if s.link == nil || q.TenantID != c.TenantID || q.ActorKind != authorization.SubjectUser || q.UserID == "" || string(q.ActorID) != string(q.UserID) ||
		q.OperationID != oneTapStartOperationID || q.AnonymousFlowID != "" || q.RecordID == "" || q.LinkMode != 0 {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	coordinator, _, err := s.coordinator(&oneTapStartPhase{service: s})
	if err != nil {
		return identity.CommandResult{}, err
	}
	// The kernel authorizes a user-bound command query on that user.
	caller := s.caller(oneTapStartOperationID, "identity.user", string(q.UserID))
	caller.Request.Subject = authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(q.UserID)}
	return coordinator.RecoverFeatureCommand(ctx, q, caller)
}

// Format hides trust and key custody.
func (OneTapLinkStartConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OneTapLinkStartConfig(redacted)"))
}

// MarshalJSON refuses automatic serialization of the trusted configuration.
func (OneTapLinkStartConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText refuses automatic serialization of the trusted configuration.
func (OneTapLinkStartConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Format hides the borrowed session bearer and CSRF token.
func (OneTapLinkStartRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OneTapLinkStartRequest(redacted)"))
}

// MarshalJSON refuses accidental export of the session bearer.
func (OneTapLinkStartRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText refuses accidental export of the session bearer.
func (OneTapLinkStartRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
