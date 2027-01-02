package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

const (
	logoutStartOperation    = "identity.oauth.logout-start"
	logoutStartPath         = "/v1/oauth/logout-start"
	logoutCompleteOperation = "identity.oauth.logout-complete"
	logoutCompletePath      = "/v1/oauth/logout-complete"
)

// LogoutOutcome is the closed RP-Initiated Logout outcome code. An unknown
// commit is not an outcome: the service returns identity.UnknownCommitError.
type LogoutOutcome string

const (
	LogoutProviderRedirect LogoutOutcome = "provider_redirect"
	LogoutLocalOnly        LogoutOutcome = "local_only"
	LogoutRedirect         LogoutOutcome = "redirect"
	LogoutProviderComplete LogoutOutcome = "provider_complete"
	LogoutProviderError    LogoutOutcome = "provider_error"
	LogoutTimeout          LogoutOutcome = "timeout"
)

// LogoutStartInput passes the original cookie, synchronizer token and request
// to the native owner, which authenticates them. A revoked cookie may still
// replay its original keyed request there, so transport does not look it up.
type LogoutStartInput struct {
	TenantID       identity.TenantID
	ProviderID     string
	IdempotencyKey identity.IdempotencyKey
	FinalRedirect  string
	Session        bearer.BearerCredential
	CSRF           session.CSRFToken
	Origin         string
}

// LogoutCompleteInput is the provider's return. Origin is the trusted
// deployment origin and RawQuery the request line's query, never a header.
type LogoutCompleteInput struct {
	TenantID identity.TenantID
	Origin   string
	RawQuery string
}

// LogoutResult is one committed logout outcome. Redirect is set only for
// LogoutProviderRedirect and LogoutRedirect.
type LogoutResult struct {
	Outcome  LogoutOutcome
	Redirect string
}

// LogoutRateSource attributes callback quota to the provider and original
// transaction authenticated by the owner, never to raw state.
type LogoutRateSource struct {
	ProviderID    string
	TransactionID string
	Lifetime      time.Duration
}

func (LogoutStartInput) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.LogoutStartInput(redacted)"))
}
func (LogoutStartInput) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (LogoutStartInput) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (LogoutCompleteInput) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.LogoutCompleteInput(redacted)"))
}
func (LogoutCompleteInput) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (LogoutCompleteInput) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (LogoutResult) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.LogoutResult(redacted)"))
}

// LogoutService is the native OAuth logout owner. FinalRedirectAllowlist
// reports the owner's exact final-page allowlist; the transport allowlist
// must contain every entry.
type LogoutService interface {
	StartLogout(context.Context, LogoutStartInput) (LogoutResult, error)
	LogoutRateSource(context.Context, LogoutCompleteInput) (LogoutRateSource, error)
	CompleteLogout(context.Context, LogoutCompleteInput) (LogoutResult, error)
	FinalRedirectAllowlist() []string
}

// LogoutConfig selects both logout routes for one deployment origin. Cookie
// is the session cookie the start route clears. FinalRedirectAllowlist bounds
// the completion's 303 independently of the owner.
type LogoutConfig struct {
	Network                identityhttp.NetworkConfig
	Service                LogoutService
	Rate                   *identityhttp.AuthRateLimiter
	Cookie                 session.CookiePolicy
	Origin                 identityhttp.Origin
	FinalRedirectAllowlist []string
	MaximumDuration        time.Duration
}

func (LogoutConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.LogoutConfig(redacted)"))
}
func (LogoutConfig) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (LogoutConfig) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

type logoutStartState struct {
	facts   identityhttp.NetworkFacts
	request LogoutStartInput
}

type logoutCompleteState struct {
	facts   identityhttp.NetworkFacts
	request LogoutCompleteInput
	source  LogoutRateSource
}

// NewLogoutFeature selects POST /v1/oauth/logout-start and GET
// /v1/oauth/logout-complete. Construction refuses an owner whose final-page
// allowlist the transport allowlist does not contain. It performs no I/O.
func NewLogoutFeature(c LogoutConfig) (identityhttp.Feature, error) {
	if missing(c.Service) || !c.Rate.Configured() || len(c.FinalRedirectAllowlist) > 64 {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	c.FinalRedirectAllowlist = slices.Clone(c.FinalRedirectAllowlist)
	for _, target := range c.FinalRedirectAllowlist {
		if _, err := oauth.NewValidatedCallbackURL(target, c.FinalRedirectAllowlist); err != nil {
			return identityhttp.Feature{}, identityhttp.ErrInvalidInput
		}
	}
	for _, target := range c.Service.FinalRedirectAllowlist() {
		if !slices.Contains(c.FinalRedirectAllowlist, target) {
			return identityhttp.Feature{}, identityhttp.ErrInvalidInput
		}
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	start, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[logoutStartState]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (logoutStartState, error) {
			return c.decodeLogoutStart(r, network, decoder, csrf, cookie.Name)
		},
		Authenticate: func(_ *http.Request, s logoutStartState) (logoutStartState, error) { return s, nil },
		Admit:        c.admitLogoutStart,
		Handle: func(w http.ResponseWriter, r *http.Request, s logoutStartState) {
			c.serveLogoutStart(w, r, s, cookie.String())
		},
		Reject: rejectProviderRefresh,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	complete, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[logoutCompleteState]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (logoutCompleteState, error) {
			return c.decodeLogoutComplete(r, network, decoder, origins)
		},
		Authenticate: c.authenticateLogoutComplete,
		Admit:        c.admitLogoutComplete,
		Handle:       c.serveLogoutComplete,
		Reject:       rejectProviderRefresh,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	startOp, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/oauth", OperationID: logoutStartOperation, Handler: start, MaximumSerializedBytes: 16384,
		// #nosec G101 -- CSRF header name and policy, not a credential.
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	startOp.Wire = logoutStartWire(cookie.Name, c.Origin)
	completeOp, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/oauth", OperationID: logoutCompleteOperation, Handler: complete, MaximumSerializedBytes: 16384,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	completeOp.Wire = logoutCompleteWire()
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/oauth", Operations: []identityhttp.OperationDescriptor{startOp, completeOp}})
}

func (c LogoutConfig) decodeLogoutStart(r *http.Request, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder, cookie string) (s logoutStartState, err error) {
	if r.Method != http.MethodPost || r.URL.Path != logoutStartPath || r.URL.EscapedPath() != logoutStartPath || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	s.facts, err = network.Resolve(r)
	if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Scheme() != "https" || s.facts.Origin() != string(c.Origin) {
		return s, identity.ForbiddenError{}
	}
	key, err := decoder.RequiredIdempotencyKey(r)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	original, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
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
	if err != nil || len(body) == 0 || len(body) > 2 || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	var provider, final string
	if json.Unmarshal(body["provider"], &provider) != nil || provider == "" || len(provider) > 128 {
		return s, identityhttp.ErrInvalidInput
	}
	if raw, selected := body["finalRedirect"]; selected {
		if json.Unmarshal(raw, &final) != nil || final == "" {
			return s, identityhttp.ErrInvalidInput
		}
		if !slices.Contains(c.FinalRedirectAllowlist, final) {
			return s, identityhttp.ErrInvalidInput
		}
	} else if len(body) != 1 {
		return s, identityhttp.ErrInvalidInput
	}
	s.request = LogoutStartInput{TenantID: s.facts.TenantID(), ProviderID: provider, IdempotencyKey: key, FinalRedirect: final,
		Session: original, CSRF: token, Origin: string(c.Origin)}
	return s, nil
}

func (c LogoutConfig) admitLogoutStart(r *http.Request, s logoutStartState) error {
	// The provider ID is client-selected; keying the IP bucket by it would let
	// a client mint fresh buckets. Like completion, the bucket is the route.
	admission, err := c.Rate.AdmitProviderIP(r.Context(), s.facts, logoutStartOperation, logoutStartOperation)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return providerRateFailure{retry: admission.RetryAfter}
	}
	if err != nil || !admission.Allowed {
		return identityhttp.ErrRateUnavailable
	}
	return nil
}

// validProviderLogoutRedirect accepts only an absolute HTTPS URL without a
// fragment or user information; the owner renders it from the bound profile.
func validProviderLogoutRedirect(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == "" && !u.ForceQuery && len(raw) <= 8192
}

func (c LogoutConfig) serveLogoutStart(w http.ResponseWriter, r *http.Request, s logoutStartState, deletion string) {
	result, err := c.Service.StartLogout(r.Context(), s.request)
	if err := providerRefreshOutcomeError(err, r.Context().Err(), true); err != nil {
		rejectProviderRefresh(w, r, err)
		return
	}
	out := struct {
		Outcome  LogoutOutcome `json:"outcome"`
		Redirect string        `json:"redirect,omitempty"`
	}{Outcome: result.Outcome}
	switch {
	case result.Outcome == LogoutProviderRedirect && validProviderLogoutRedirect(result.Redirect):
		out.Redirect = result.Redirect
	case result.Outcome == LogoutLocalOnly && result.Redirect == "":
	default:
		rejectProviderRefresh(w, r, identityhttp.ErrUnavailable)
		return
	}
	// The local session is revoked in both outcomes.
	w.Header().Add("Set-Cookie", deletion)
	writeProviderAccountJSON(w, http.StatusOK, out)
}

// logoutQueryCheckpoint runs just before completion reads its query. The
// same query already passed the credential envelope, so only a cancellation
// arriving in between can refuse it; internal tests cancel here to pin that
// outcome. Production never replaces it.
var logoutQueryCheckpoint = func(context.Context) {}

func (c LogoutConfig) decodeLogoutComplete(r *http.Request, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, origins *identityhttp.OriginGuard) (s logoutCompleteState, err error) {
	if r.Method != http.MethodGet || r.URL.Path != logoutCompletePath || r.URL.EscapedPath() != logoutCompletePath || r.URL.RawQuery == "" || len(r.Trailer) != 0 || r.ContentLength > 0 {
		return s, identityhttp.ErrInvalidInput
	}
	s.facts, err = network.Resolve(r)
	if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Scheme() != "https" || s.facts.Origin() != string(c.Origin) {
		return s, identity.ForbiddenError{}
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if callbackOriginPresent(r) {
		if _, err := origins.CheckBound(r, c.Origin); err != nil {
			return s, identity.ForbiddenError{}
		}
	}
	logoutQueryCheckpoint(r.Context())
	if _, err := decoder.Query(r); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	s.request = LogoutCompleteInput{TenantID: s.facts.TenantID(), Origin: string(c.Origin), RawQuery: r.URL.RawQuery}
	return s, nil
}

func (c LogoutConfig) authenticateLogoutComplete(r *http.Request, s logoutCompleteState) (logoutCompleteState, error) {
	// The shared route learns its provider only from the owner's lookup, so
	// the IP stage meters this route before that lookup runs.
	admission, err := c.Rate.AdmitProviderIP(r.Context(), s.facts, logoutCompleteOperation, logoutCompleteOperation)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return s, providerRateFailure{retry: admission.RetryAfter}
	}
	if err != nil || !admission.Allowed {
		return s, identityhttp.ErrRateUnavailable
	}
	s.source, err = c.Service.LogoutRateSource(r.Context(), s.request)
	return s, err
}

func (c LogoutConfig) admitLogoutComplete(r *http.Request, s logoutCompleteState) error {
	admission, err := c.Rate.AdmitProviderTransaction(r.Context(), s.facts, logoutCompleteOperation, s.source.ProviderID, s.source.TransactionID, s.source.Lifetime)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return providerRateFailure{retry: admission.RetryAfter}
	}
	if err != nil || !admission.Allowed {
		return identityhttp.ErrRateUnavailable
	}
	return nil
}

func (c LogoutConfig) serveLogoutComplete(w http.ResponseWriter, r *http.Request, s logoutCompleteState) {
	result, err := c.Service.CompleteLogout(r.Context(), s.request)
	if err := providerRefreshOutcomeError(err, r.Context().Err(), true); err != nil {
		rejectProviderRefresh(w, r, err)
		return
	}
	switch result.Outcome {
	case LogoutRedirect:
		// The owner already re-checked its allowlist; this is defence against
		// a mismatched composition, never a fallback.
		if !slices.Contains(c.FinalRedirectAllowlist, result.Redirect) || r.Context().Err() != nil {
			rejectProviderRefresh(w, r, identityhttp.ErrUnavailable)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Location", result.Redirect)
		w.WriteHeader(http.StatusSeeOther)
	case LogoutProviderComplete, LogoutProviderError, LogoutTimeout:
		if result.Redirect != "" {
			rejectProviderRefresh(w, r, identityhttp.ErrUnavailable)
			return
		}
		writeProviderAccountJSON(w, http.StatusOK, struct {
			Outcome LogoutOutcome `json:"outcome"`
		}{result.Outcome})
	case LogoutProviderRedirect, LogoutLocalOnly:
		// Start outcomes are never completion outcomes.
		rejectProviderRefresh(w, r, identityhttp.ErrUnavailable)
	default:
		rejectProviderRefresh(w, r, identityhttp.ErrUnavailable)
	}
}
