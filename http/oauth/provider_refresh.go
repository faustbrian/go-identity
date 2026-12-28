package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const providerRefreshOperation = "identity.account.refresh-token"
const providerRefreshPath = "/v1/account/refresh-token"

// ProviderRefreshInput carries original browser custody to the native owner.
// The closed client request supplies only Account and ExpectedVersion.
type ProviderRefreshInput struct {
	TenantID        identity.TenantID
	Account         identity.AccountID
	ExpectedVersion uint64
	Session         auth.BearerCredential
	CSRFToken       session.CSRFToken
	Caller          authorization.DecisionContext
	Origin, Network string
}

// Format omits the original browser credential and request metadata.
func (ProviderRefreshInput) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.ProviderRefreshInput(redacted)"))
}

// MarshalJSON refuses implicit export of browser custody.
func (ProviderRefreshInput) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

// MarshalText refuses implicit export of browser custody.
func (ProviderRefreshInput) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

// ProviderRefreshResult is the native owner's original receipt, not a token
// or current provider assertion. A revoked grant has no access expiry.
type ProviderRefreshResult struct {
	CommandID       identity.CommandID
	BeforeVersion   uint64
	AfterVersion    uint64
	AccessExpiresAt time.Time
	Rejected        bool
}

// ProviderRefreshService reauthenticates the submitted cookie and CSRF at the
// native boundary. It owns the account/provider binding, token custody, one
// attempt per grant version, current authorization and original receipt.
type ProviderRefreshService interface {
	RefreshProvider(context.Context, ProviderRefreshInput) (ProviderRefreshResult, error)
}

// ProviderRefreshConfig selects one configured provider and original cookie
// profile. The borrowed service must be tied to the same provider as the IP
// quota, and must be bounded and concurrency-safe.
type ProviderRefreshConfig struct {
	Network         identityhttp.NetworkConfig
	ProviderID      string
	Service         ProviderRefreshService
	Sessions        *session.SessionService
	Rate            *identityhttp.AuthRateLimiter
	Cookie          session.CookiePolicy
	Origin          identityhttp.Origin
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format omits deployment policy and borrowed owners.
func (ProviderRefreshConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.ProviderRefreshConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ProviderRefreshConfig) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

// MarshalText refuses implicit runtime configuration export.
func (ProviderRefreshConfig) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

type providerRefreshState struct {
	facts   identityhttp.NetworkFacts
	request ProviderRefreshInput
	session session.GetResult
}

func newProviderRefreshOperation(c ProviderRefreshConfig) (identityhttp.OperationDescriptor, error) {
	if !c.Sessions.Configured() || !c.Rate.Configured() || missing(c.Service) || c.PolicyRevision == 0 || c.Now == nil {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	if _, err := identity.ParseAccountID(c.ProviderID); err != nil {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	h, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[providerRefreshState]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (providerRefreshState, error) {
			return c.decodeRefresh(r, network, decoder, csrf, cookie.Name)
		},
		Authenticate: c.authenticateRefresh,
		Admit: func(_ *http.Request, s providerRefreshState) error {
			if s.session.ValidateAt(c.Now()) != nil {
				return identity.ForbiddenError{}
			}
			return nil
		},
		Handle: c.serveRefresh,
		Reject: rejectRefreshAttempt,
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/oauth", OperationID: providerRefreshOperation, Handler: h, MaximumSerializedBytes: 16384,
		// #nosec G101 -- CSRF header name and policy, not a credential.
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
	})
	if err == nil {
		op.Wire = providerRefreshWire(cookie.Name, c.Origin)
	}
	return op, err
}

func (c ProviderRefreshConfig) decodeRefresh(r *http.Request, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder, cookie string) (s providerRefreshState, err error) {
	if r.Method != http.MethodPost || r.URL.Path != providerRefreshPath || r.URL.EscapedPath() != providerRefreshPath || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	s.facts, err = network.Resolve(r)
	if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Origin() != string(c.Origin) {
		return s, identity.ForbiddenError{}
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	bearer, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if !present {
		return s, identity.ForbiddenError{}
	}
	token, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, identity.ForbiddenError{}
	}
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	if err != nil || len(body) != 2 || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	var rawAccount string
	var version uint64
	if json.Unmarshal(body["accountID"], &rawAccount) != nil || json.Unmarshal(body["expectedTokenVersion"], &version) != nil || version == 0 || version == math.MaxUint64 {
		return s, identityhttp.ErrInvalidInput
	}
	account, err := identity.ParseAccountID(rawAccount)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	s.request = ProviderRefreshInput{TenantID: s.facts.TenantID(), Account: account, ExpectedVersion: version,
		Session: bearer, CSRFToken: token, Origin: string(c.Origin), Network: s.facts.ClientIP().String()}
	return s, nil
}

func (c ProviderRefreshConfig) authenticateRefresh(r *http.Request, s providerRefreshState) (providerRefreshState, error) {
	budget, err := c.Rate.AdmitProviderIP(r.Context(), s.facts, providerRefreshOperation, c.ProviderID)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return s, providerRateFailure{retry: budget.RetryAfter}
	}
	if err != nil || !budget.Allowed {
		return s, identityhttp.ErrRateUnavailable
	}
	token, err := session.ParseToken(s.request.Session.Token())
	if err != nil {
		return s, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return s, identity.ForbiddenError{}
	}
	s.session, err = c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.request.TenantID, Credential: credential})
	if err != nil {
		return s, err
	}
	now := c.Now()
	if s.session.ValidateAt(now) != nil {
		return s, identity.ForbiddenError{}
	}
	bindings, err := s.session.Session.Bindings()
	if err != nil || bindings.TenantID != s.request.TenantID || bindings.Authentication.Kind == session.AuthenticationAnonymous {
		return s, identity.ForbiddenError{}
	}
	s.request.Caller = authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{
		Tenant: authorization.TenantID(s.request.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(bindings.UserID)},
		Action: providerRefreshOperation, Resource: authorization.Resource{Type: "identity.account", ID: authorization.ResourceID(s.request.Account)},
		Environment: authorization.Environment{Time: now.UTC()},
	}}
	return s, nil
}

type refreshResponse struct {
	CommandID       identity.CommandID `json:"commandID"`
	BeforeVersion   uint64             `json:"beforeVersion"`
	AfterVersion    uint64             `json:"afterVersion"`
	Outcome         string             `json:"outcome"`
	AccessExpiresAt *time.Time         `json:"accessExpiresAt,omitempty"`
}

func (c ProviderRefreshConfig) serveRefresh(w http.ResponseWriter, r *http.Request, s providerRefreshState) {
	if s.session.ValidateAt(c.Now()) != nil {
		rejectRefreshAttempt(w, r, identity.ForbiddenError{})
		return
	}
	result, err := c.Service.RefreshProvider(r.Context(), s.request)
	if err := providerRefreshOutcomeError(err, r.Context().Err(), s.session.ValidateAt(c.Now()) == nil); err != nil {
		rejectRefreshAttempt(w, r, err)
		return
	}
	id, err := identity.ParseCommandID(string(result.CommandID))
	if err != nil || result.BeforeVersion != s.request.ExpectedVersion || result.AfterVersion != result.BeforeVersion+1 || result.Rejected != result.AccessExpiresAt.IsZero() {
		rejectRefreshAttempt(w, r, identityhttp.ErrUnavailable)
		return
	}
	response := refreshResponse{CommandID: id, BeforeVersion: result.BeforeVersion, AfterVersion: result.AfterVersion, Outcome: "refreshed"}
	if result.Rejected {
		response.Outcome = "revoked"
	}
	if !result.AccessExpiresAt.IsZero() {
		response.AccessExpiresAt = new(result.AccessExpiresAt.UTC())
	}
	writeProviderAccountJSON(w, http.StatusOK, response)
}

func providerRefreshOutcomeError(native, request error, sessionCurrent bool) error {
	if !sessionCurrent {
		return identityhttp.ErrUnavailable
	}
	if request != nil {
		// A provider attempt may already be uncertain when the request times
		// out. Keep its original scoped locator, but never deliver success or
		// other details through an expired request.
		if _, unknown := errors.AsType[identity.UnknownCommitError](native); !unknown {
			return identityhttp.ErrUnavailable
		}
	}
	return native
}

type refreshErrorResponse struct {
	Error     string             `json:"error"`
	CommandID identity.CommandID `json:"commandID,omitempty"`
}

// rejectProviderRefresh is the shared provider-account rejection, which still
// answers an unknown original outcome with 503 and its command.
func rejectProviderRefresh(w http.ResponseWriter, r *http.Request, err error) {
	rejectProviderOutcome(w, r, err, http.StatusServiceUnavailable)
}

// rejectRefreshAttempt rejects the refresh route, where an unknown original
// outcome is 202 with its command: repeat the same account and version, never
// start a second exchange. 503 stays for an outage with no known outcome.
func rejectRefreshAttempt(w http.ResponseWriter, r *http.Request, err error) {
	rejectProviderOutcome(w, r, err, http.StatusAccepted)
}

func rejectProviderOutcome(w http.ResponseWriter, _ *http.Request, err error, unknownStatus int) {
	status := http.StatusServiceUnavailable
	out := refreshErrorResponse{Error: "unavailable"}
	switch {
	case errors.Is(err, identityhttp.ErrInvalidInput):
		status, out.Error = http.StatusBadRequest, "invalid_request"
	default:
		if limited, ok := errors.AsType[providerRateFailure](err); ok {
			status, out.Error = http.StatusTooManyRequests, "rate_limited"
			retry := min(max(limited.retry, time.Second), time.Hour)
			w.Header().Set("Retry-After", strconv.FormatInt(int64((retry+time.Second-1)/time.Second), 10))
		} else if _, ok := errors.AsType[identity.ForbiddenError](err); ok {
			status, out.Error = http.StatusForbidden, "denied"
		} else if _, ok := errors.AsType[identity.ConflictError](err); ok {
			status, out.Error = http.StatusConflict, "conflict"
		} else if _, ok := errors.AsType[identity.InvalidInputError](err); ok {
			status, out.Error = http.StatusBadRequest, "invalid_request"
		} else if unknown, ok := errors.AsType[identity.UnknownCommitError](err); ok {
			if id, invalid := identity.ParseCommandID(string(unknown.CommandID)); invalid == nil {
				status, out.Error, out.CommandID = unknownStatus, "unknown", id
			}
		}
	}
	writeProviderAccountJSON(w, status, out)
}

func writeProviderAccountJSON(w http.ResponseWriter, status int, out any) {
	body, err := json.Marshal(out)
	if err != nil {
		status, body = http.StatusServiceUnavailable, []byte(`{"error":"unavailable"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
