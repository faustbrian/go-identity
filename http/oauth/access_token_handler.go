package oauthhttp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// #nosec G101 -- API route path, not a credential.
const providerAccessTokenPath = "/v1/account/access-token"

// ProviderAccessTokenInput borrows original cookie/CSRF custody and portable
// exact selection. Caller is derived from the validated session, not a policy
// allowance. The native owner must freshly authenticate and authorize it.
// Copies share one request-bound rate handoff; retaining this input is forbidden.
type ProviderAccessTokenInput struct {
	Access    oauth.AccessTokenRequest
	TenantID  identity.TenantID
	Session   auth.BearerCredential
	CSRFToken session.CSRFToken
	Caller    authorization.DecisionContext
	Origin    string
	admission *providerAccessTokenAdmission
}

// Format omits credentials, selection, correlation and internal admission.
func (ProviderAccessTokenInput) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.ProviderAccessTokenInput(redacted)"))
}

// MarshalJSON refuses implicit export of original request custody.
func (ProviderAccessTokenInput) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit export of original request custody.
func (ProviderAccessTokenInput) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

type providerAccessTokenRateKey struct{}

type providerAccessTokenAdmission struct {
	lifetime context.Context
	tenant   identity.TenantID
	user     identity.UserID
	account  identity.AccountID
	provider string
	consumed atomic.Bool
}

// ConsumeProviderRate adapts this invocation's already debited provider/IP
// budget to the native owner's freshly authenticated exact scope. It performs
// no further debit and grants no authentication or authorization. The private
// request context token, current Handle lifetime and every scope must match;
// copied inputs share one atomic consumption. Derived contexts are permitted
// only while preserving that token and live cancellation. No callback or IO runs.
func (in ProviderAccessTokenInput) ConsumeProviderRate(ctx context.Context, tenant identity.TenantID, user identity.UserID, account identity.AccountID, provider string) error {
	a := in.admission
	if a == nil || ctx == nil || ctx.Value(providerAccessTokenRateKey{}) != a ||
		tenant != a.tenant || user != a.user || account != a.account || provider != a.provider {
		return identity.ForbiddenError{}
	}
	if ctx.Err() != nil || a.lifetime.Err() != nil {
		return identity.UnavailableError{}
	}
	if !a.consumed.CompareAndSwap(false, true) {
		return identity.ForbiddenError{}
	}
	if ctx.Err() != nil || a.lifetime.Err() != nil {
		return identity.UnavailableError{}
	}
	return nil
}

// ProviderAccessTokenService freshly validates original session, CSRF, account,
// scope, policy and grant authority. It must consume this request's rate handoff
// against its authenticated native scope before returning access-only custody.
// Calls are synchronous, context-bounded and concurrency-safe; no input is retained.
type ProviderAccessTokenService interface {
	AccessProviderToken(context.Context, ProviderAccessTokenInput) (oauth.AccessTokenResult, error)
}

// ProviderAccessTokenConfig selects an exact provider and existing cookie,
// session and shared rate owners. All owners are borrowed and must outlive the
// handler. Now is trusted, prompt and concurrency-safe. MaximumDuration is
// 1ms..30s; earlier request deadlines win. Construction performs no IO.
type ProviderAccessTokenConfig struct {
	Network         identityhttp.NetworkConfig
	ProviderID      string
	Service         ProviderAccessTokenService
	Sessions        *session.SessionService
	Rate            *identityhttp.AuthRateLimiter
	Cookie          session.CookiePolicy
	Origin          identityhttp.Origin
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format omits selected deployment policy and borrowed owners.
func (ProviderAccessTokenConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.ProviderAccessTokenConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ProviderAccessTokenConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime configuration export.
func (ProviderAccessTokenConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

type providerAccessTokenState struct {
	facts   identityhttp.NetworkFacts
	input   ProviderAccessTokenInput
	session session.GetResult
	user    identity.UserID
}

// NewProviderAccessTokenHandler constructs only the raw canonical POST request
// pipeline, not a mounted feature or OpenAPI operation. It requires exact HTTPS
// tenant/Origin, one cookie, CSRF header and Idempotency-Key, and closed JSON.
// One configured provider/IP debit precedes session authentication. Fresh
// original session validity is checked before and after the synchronous native
// call. Only access-token custody is explicitly encoded, never refresh/ID tokens,
// sessions or provider diagnostics. No provider call, retry or session issue occurs.
func NewProviderAccessTokenHandler(c ProviderAccessTokenConfig) (http.Handler, error) {
	if !c.Sessions.Configured() || !c.Rate.Configured() || missing(c.Service) || c.PolicyRevision == 0 || c.Now == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	if _, err := identity.ParseAccountID(c.ProviderID); err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[providerAccessTokenState]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (providerAccessTokenState, error) {
			return c.decodeProviderAccessToken(r, network, decoder, csrf, cookie.Name)
		},
		Authenticate: c.authenticateProviderAccessToken,
		Admit: func(_ *http.Request, s providerAccessTokenState) error {
			if !providerAccessTokenSessionCurrent(s.session, c.Now()) {
				return identity.ForbiddenError{}
			}
			return nil
		},
		Handle: c.serveProviderAccessToken,
		Reject: rejectProviderAccessToken,
	})
}

func (c ProviderAccessTokenConfig) decodeProviderAccessToken(r *http.Request, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder, cookie string) (s providerAccessTokenState, err error) {
	if r.Method != http.MethodPost || r.URL.Path != providerAccessTokenPath || r.URL.EscapedPath() != providerAccessTokenPath || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	key, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	s.facts, err = network.Resolve(r)
	if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Origin() != string(c.Origin) {
		return s, identity.ForbiddenError{}
	}
	bearer, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if !present {
		return s, identity.ForbiddenError{}
	}
	csrfToken, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, identity.ForbiddenError{}
	}
	access, err := decodeAccessTokenBody(decoder, r, key)
	if err != nil {
		return s, err
	}
	s.input = ProviderAccessTokenInput{Access: access, TenantID: s.facts.TenantID(), Session: bearer, CSRFToken: csrfToken, Origin: string(c.Origin)}
	return s, nil
}

func providerAccessTokenSessionCurrent(observed session.GetResult, now time.Time) bool {
	if observed.ValidateAt(now) != nil {
		return false
	}
	// Get admitted the session at the cross-clock instant (a database-stamped
	// sign-in may lead this host); judge freshness at the same instant.
	at, err := observed.Session.DeadlineInstant(now)
	if err != nil {
		return false
	}
	lifetime, err := observed.Session.Lifetime(at)
	return err == nil && lifetime.Fresh
}

func (c ProviderAccessTokenConfig) authenticateProviderAccessToken(r *http.Request, s providerAccessTokenState) (providerAccessTokenState, error) {
	budget, err := c.Rate.AdmitProviderIP(r.Context(), s.facts, providerAccessTokenOperation, c.ProviderID)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return s, providerRateFailure{retry: budget.RetryAfter}
	}
	if err != nil || !budget.Allowed {
		return s, identityhttp.ErrRateUnavailable
	}
	token, err := session.ParseToken(s.input.Session.Token())
	if err != nil {
		return s, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return s, identity.ForbiddenError{}
	}
	s.session, err = c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.input.TenantID, Credential: credential})
	if err != nil {
		return s, err
	}
	now := c.Now()
	if !providerAccessTokenSessionCurrent(s.session, now) {
		return s, identity.ForbiddenError{}
	}
	bindings, err := s.session.Session.Bindings()
	if err != nil || bindings.TenantID != s.input.TenantID || bindings.Authentication.Kind == session.AuthenticationAnonymous {
		return s, identity.ForbiddenError{}
	}
	s.user = bindings.UserID
	s.input.Caller = authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{
		Tenant: authorization.TenantID(bindings.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(bindings.UserID)},
		Action: providerAccessTokenOperation, Resource: authorization.Resource{Type: "identity.account", ID: authorization.ResourceID(s.input.Access.Account)}, Environment: authorization.Environment{Time: now.UTC()},
	}}
	if s.input.Caller.Validate() != nil {
		return s, identityhttp.ErrUnavailable
	}
	return s, nil
}

func (c ProviderAccessTokenConfig) serveProviderAccessToken(w http.ResponseWriter, r *http.Request, s providerAccessTokenState) {
	if !providerAccessTokenSessionCurrent(s.session, c.Now()) {
		rejectProviderAccessToken(w, r, identity.ForbiddenError{})
		return
	}
	lifetime, cancel := context.WithCancel(r.Context())
	defer cancel()
	admission := &providerAccessTokenAdmission{lifetime: lifetime, tenant: s.input.TenantID, user: s.user, account: s.input.Access.Account, provider: c.ProviderID}
	ctx := context.WithValue(lifetime, providerAccessTokenRateKey{}, admission)
	s.input.admission = admission
	result, err := c.Service.AccessProviderToken(ctx, s.input)
	defer result.Destroy()
	if ctx.Err() != nil || !providerAccessTokenSessionCurrent(s.session, c.Now()) {
		rejectProviderAccessToken(w, r, identityhttp.ErrUnavailable)
		return
	}
	if err != nil {
		rejectProviderAccessToken(w, r, err)
		return
	}
	if !admission.consumed.Load() {
		rejectProviderAccessToken(w, r, identityhttp.ErrUnavailable)
		return
	}
	started, err := writeAccessTokenResponse(w, r, result)
	if err != nil && !started {
		rejectProviderAccessToken(w, r, err)
	}
}

func rejectProviderAccessToken(w http.ResponseWriter, r *http.Request, err error) {
	if pending, ok := errors.AsType[identity.InProgressError](err); ok {
		if id, invalid := identity.ParseCommandID(string(pending.CommandID)); invalid == nil {
			retry := min(max(pending.RetryAfter, time.Second), time.Hour)
			w.Header().Set("Retry-After", strconv.FormatInt(int64((retry+time.Second-1)/time.Second), 10))
			writeProviderAccountJSON(w, http.StatusConflict, refreshErrorResponse{Error: "in_progress", CommandID: id})
			return
		}
		err = identityhttp.ErrUnavailable
	}
	if conflict, ok := errors.AsType[identity.ConflictError](err); ok {
		out := refreshErrorResponse{Error: "conflict"}
		if conflict.CommandID != "" {
			id, invalid := identity.ParseCommandID(string(conflict.CommandID))
			if invalid != nil {
				rejectProviderRefresh(w, r, identityhttp.ErrUnavailable)
				return
			}
			out.CommandID = id
		}
		writeProviderAccountJSON(w, http.StatusConflict, out)
		return
	}
	if _, invalid := errors.AsType[oauth.AccessTokenInvalidRequestError](err); invalid {
		err = identityhttp.ErrInvalidInput
	}
	rejectProviderRefresh(w, r, err)
}
