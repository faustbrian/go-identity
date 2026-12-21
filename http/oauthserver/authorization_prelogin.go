package oauthserverhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

const authorizationPreloginDisplayOperation = "identity.oauth-server.client-get-public-prelogin"
const authorizationPreloginDisplayPath = "/v1/oauth-server/client-get-public-prelogin"
const authorizationContextHeader = "X-OAuth-Authorize-Context"

// AuthorizationPreloginConfig selects the actual original signed-context owner
// and existing shared auth admission. No caller-provided signer, store, replay
// or transaction callbacks are accepted. Owners are borrowed and concurrent-safe.
type AuthorizationPreloginConfig struct {
	Service  *oauth.AuthorizationPreloginService
	AuthRate *identityhttp.AuthRateLimiter
}

func (AuthorizationPreloginConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.AuthorizationPreloginConfig(redacted)"))
}
func (AuthorizationPreloginConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (AuthorizationPreloginConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

type authorizationPreloginOwner interface {
	Begin(context.Context, oauth.AuthorizationPreloginRequest) (oauth.AuthorizationPreloginResult, error)
	Authorize(context.Context, oauth.AuthorizationPreloginContinueRequest) (oauth.AuthorizeResult, error)
	ClientGetPublicPrelogin(context.Context, oauth.ClientGetPublicPreloginRequest) (oauth.ClientGetPublicPreloginResult, error)
}

type authorizationPreloginHTTPProfile struct {
	native authorizationPreloginOwner
	rate   *identityhttp.AuthRateLimiter
}

// NewFeatureWithPublicAuthorizationPrelogin adds only the explicitly selected
// original signed authorization transaction to public/Basic browser code/S256.
// Anonymous managed GET authorize returns login_required with context and its
// separate original flow cookie; configured legacy clients retain the bare
// login-required response. POST continue accepts either the existing consent body
// or exactly client_id/authorize_context with the real flow/session/CSRF cookies.
// The display GET carries context only in its dedicated header, not the URL.
// Silent/account-set variants remain unselected. Default constructors and
// authenticated authorization are unchanged. Construction creates no resources.
func NewFeatureWithPublicAuthorizationPrelogin(ctx context.Context, c FeatureConfig, browser HumanAuthorizationConfig, selected AuthorizationPreloginConfig) (identityhttp.Feature, error) {
	if selected.Service == nil || !selected.AuthRate.Configured() {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	base, err := NewFeatureWithPublicCode(ctx, c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	profile := &authorizationPreloginHTTPProfile{native: selected.Service, rate: selected.AuthRate}
	feature, err := newHumanAuthorizationFeature(ctx, c, browser, base, humanAuthorizationProfile{public: true, prelogin: profile})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return appendAuthorizationPreloginDisplay(ctx, c, feature, profile)
}

func authorizationContextText(value string) bool {
	if len(value) < 1 || len(value) > 16384 {
		return false
	}
	for _, b := range []byte(value) {
		if b <= 32 || b >= 127 {
			return false
		}
	}
	return true
}

func authorizationPreloginCookie(decoder *identityhttp.RequestDecoder, r *http.Request) (session.Token, error) {
	credential, _, err := decoder.CookieBearer(r, session.OAuthAuthorizationPreAuthCookieName, identityhttp.HeaderRequired)
	if err != nil {
		return session.Token{}, oauth.ErrInvalidRequest
	}
	return session.ParseToken(credential.Token())
}

func (p *authorizationPreloginHTTPProfile) begin(w http.ResponseWriter, r *http.Request, now func() time.Time, issuer string, request oauth.AuthorizeRequest, facts identityhttp.NetworkFacts) {
	admitted, err := p.rate.AdmitOriginalFlow(r.Context(), facts)
	if err != nil || !admitted.Allowed {
		rejectHumanAuthorization(w, r, http.MethodGet, transport.RateFailure(admitted.RetryAfter, err))
		return
	}
	out, err := p.native.Begin(r.Context(), oauth.AuthorizationPreloginRequest{TenantID: request.TenantID, Request: request.Request, Network: request.Network})
	if err != nil {
		rejectHumanAuthorization(w, r, http.MethodGet, err)
		return
	}
	bound, err := out.Issuance.Flow.OAuthAuthorizationBindings()
	if err != nil || out.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || out.Issuance.Replayed ||
		bound.Scope.Issuer != issuer || bound.Scope.ClientID != request.Request.ClientID || bound.Transaction.Binding.Intent.TenantID != request.TenantID {
		rejectHumanAuthorization(w, r, http.MethodGet, oauth.ErrUnavailable)
		return
	}
	expires := bound.Transaction.Binding.ExpiresAt.Truncate(time.Second)
	cookie := out.Issuance.Cookie
	sampled := now()
	remaining := expires.Sub(sampled) / time.Second
	currentOriginalClock := !sampled.IsZero() && !sampled.Before(bound.Transaction.Binding.IssuedAt) && remaining >= 1
	exactHostScope := cookie.Name == session.OAuthAuthorizationPreAuthCookieName && cookie.Path == "/" && cookie.Domain == "" && cookie.Secure && cookie.HttpOnly && cookie.SameSite == http.SameSiteLaxMode
	originalDeadline := cookie.MaxAge >= 1 && cookie.MaxAge <= 300 && !cookie.Expires.IsZero() && cookie.Expires.After(sampled) && !cookie.Expires.After(bound.Transaction.Binding.ExpiresAt)
	credentialFreeAttributes := cookie.Value == "" && cookie.Raw == "" && cookie.RawExpires == "" && len(cookie.Unparsed) == 0 && !cookie.Partitioned && !cookie.Quoted
	if !currentOriginalClock || !exactHostScope || !originalDeadline || !credentialFreeAttributes {
		rejectHumanAuthorization(w, r, http.MethodGet, oauth.ErrUnavailable)
		return
	}
	contextWire, err := out.Context.Reveal()
	if err != nil {
		rejectHumanAuthorization(w, r, http.MethodGet, oauth.ErrUnavailable)
		return
	}
	body := struct {
		Outcome string    `json:"outcome"`
		Context string    `json:"authorize_context"`
		Expires time.Time `json:"expires_at"`
	}{"login_required", contextWire, expires}
	if payload, err := json.Marshal(body); err != nil || len(payload) > 16384 {
		rejectHumanAuthorization(w, r, http.MethodGet, oauth.ErrUnavailable)
		return
	}
	wire, err := out.Issuance.Token.Reveal()
	if err != nil || r.Context().Err() != nil {
		rejectHumanAuthorization(w, r, http.MethodGet, oauth.ErrUnavailable)
		return
	}
	if _, err := session.ParseToken(wire); err != nil {
		rejectHumanAuthorization(w, r, http.MethodGet, oauth.ErrUnavailable)
		return
	}
	sampled = now()
	remaining = expires.Sub(sampled) / time.Second
	if sampled.IsZero() || sampled.Before(bound.Transaction.Binding.IssuedAt) || remaining < 1 {
		rejectHumanAuthorization(w, r, http.MethodGet, oauth.ErrAccessDenied)
		return
	}
	cookie.Value, cookie.MaxAge, cookie.Expires = wire, min(cookie.MaxAge, int(remaining)), minAuthorizationTime(cookie.Expires, expires)
	http.SetCookie(w, &cookie)
	transport.WriteJSON(w, http.StatusOK, body)
}

func minAuthorizationTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func appendAuthorizationPreloginDisplay(ctx context.Context, c FeatureConfig, feature identityhttp.Feature, profile *authorizationPreloginHTTPProfile) (identityhttp.Feature, error) {
	metadata, err := c.Service.DiscoveryOauth(ctx, oauth.DiscoveryOauthRequest{})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	handler, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[oauth.ClientGetPublicPreloginRequest]{MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (oauth.ClientGetPublicPreloginRequest, error) {
			var input oauth.ClientGetPublicPreloginRequest
			if r.URL == nil || r.URL.Path != authorizationPreloginDisplayPath || r.URL.RawPath != "" {
				return input, transport.Failure{Status: 404, Code: "invalid_request"}
			}
			if r.Method != http.MethodGet {
				return input, transport.Failure{Status: 405, Code: "invalid_request"}
			}
			if r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
				return input, oauth.ErrInvalidRequest
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return input, err
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Scheme() != "https" || facts.Origin() != metadata.Metadata.Issuer || facts.Realm() != identityhttp.RealmTenant {
				return input, transport.Failure{Status: 421, Code: "invalid_request"}
			}
			if admitted, err := profile.rate.AdmitOAuthAuthorizationPreloginIP(r.Context(), facts); err != nil || !admitted.Allowed {
				return input, transport.RateFailure(admitted.RetryAfter, err)
			}
			query, err := decoder.Query(r)
			if err != nil || len(query) != 1 || len(query.Get("clientID")) == 0 || len(query.Get("clientID")) > 128 {
				return input, oauth.ErrInvalidRequest
			}
			count := 0
			for name, values := range r.Header {
				if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Content-Type") || strings.EqualFold(name, "X-CSRF-Token") {
					return input, oauth.ErrInvalidRequest
				}
				if strings.EqualFold(name, authorizationContextHeader) {
					count++
					if len(values) != 1 || !authorizationContextText(values[0]) {
						return input, oauth.ErrInvalidRequest
					}
					input.Context = values[0]
				}
			}
			if count != 1 {
				return input, oauth.ErrInvalidRequest
			}
			input.Cookie, err = authorizationPreloginCookie(decoder, r)
			input.TenantID, input.ClientID = facts.TenantID(), query.Get("clientID")
			return input, err
		},
		Authenticate: func(r *http.Request, input oauth.ClientGetPublicPreloginRequest) (oauth.ClientGetPublicPreloginRequest, error) {
			return input, r.Context().Err()
		},
		Admit: func(r *http.Request, _ oauth.ClientGetPublicPreloginRequest) error { return r.Context().Err() },
		Handle: func(w http.ResponseWriter, r *http.Request, input oauth.ClientGetPublicPreloginRequest) {
			out, err := profile.native.ClientGetPublicPrelogin(r.Context(), input)
			if err != nil || out.ClientID != input.ClientID {
				if err == nil {
					err = oauth.ErrUnavailable
				}
				rejectHumanAuthorization(w, r, http.MethodGet, err)
				return
			}
			transport.WriteJSON(w, 200, out)
		},
		Reject: func(w http.ResponseWriter, r *http.Request, err error) {
			rejectHumanAuthorization(w, r, http.MethodGet, err)
		},
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "oauth-server", OperationID: authorizationPreloginDisplayOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = authorizationPreloginDisplayWire()
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: feature.ID(), Operations: append(feature.Operations(), op)})
}
