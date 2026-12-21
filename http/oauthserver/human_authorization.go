package oauthserverhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

// HumanAuthorizationConfig selects a browser's ordinary host-session cookie.
// It neither authenticates the cookie nor supplies session or consent authority.
// The native service must include its real session, forced-consent/OIDC and
// durable continuation owners. No UI, provider callback or session is created.
type HumanAuthorizationConfig struct {
	SessionCookie session.CookiePolicy
}

// PublicAuthorizationOptions extends explicit consent for the public-aware
// issuer. These selections compose independently; both default to disabled.
type PublicAuthorizationOptions struct {
	Silent              bool
	FreshAuthentication bool
	AccountSelection    *AccountSelectionAuthorizationConfig
}

type humanAuthorizationProfile struct {
	public, silent, fresh bool
	humanCodeSource       bool
	selection             *accountSelectionHTTPProfile
	prelogin              *authorizationPreloginHTTPProfile
}

func (HumanAuthorizationConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.HumanAuthorizationConfig(redacted)"))
}

// NewFeatureWithHumanAuthorization explicitly composes confidential code/refresh
// token operations with GET authorize and POST continue under one issuer feature.
// GET requires an explicit prompt=consent and binds the trusted HTTPS destination
// and tenant, not a synthetic sender Origin. A supplied Origin must equal that
// issuer. POST requires the original current cookie, exact issuer Origin and
// X-CSRF-Token synchronizer; native storage owns their protected validation.
// Native parsing, current authority, forced consent, one-use codes, outcomes and
// exact RP redirect remain native-owned. Unknown/historical results reveal no
// continuation or redirect. Existing constructors remain browser-route-off.
// Construction performs no IO, starts no goroutines and borrows c's owners.
func NewFeatureWithHumanAuthorization(ctx context.Context, c FeatureConfig, selected HumanAuthorizationConfig) (identityhttp.Feature, error) {
	feature, err := NewFeatureWithConfidentialCode(ctx, c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newHumanAuthorizationFeature(ctx, c, selected, feature, humanAuthorizationProfile{})
}

// NewFeatureWithHumanAuthorizationAndExchange adds the existing confidential
// browser authorization/consent routes to the explicitly selected code/refresh
// and restricted human opaque-access exchange profile. Browser session/CSRF
// rules are unchanged. Token exchange uses native configured Basic human
// clients, never browser cookies or public, workload or API-key authority.
// Only this composite also selects configured pure OAuth human-code sources:
// requests without openid use native OAuth-only parsing and fresh consent,
// without prompt, nonce or max_age. OpenID requests still require prompt=consent.
func NewFeatureWithHumanAuthorizationAndExchange(ctx context.Context, c FeatureConfig, selected HumanAuthorizationConfig) (identityhttp.Feature, error) {
	feature, err := NewFeatureWithConfidentialCodeAndHumanExchange(ctx, c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newHumanAuthorizationFeature(ctx, c, selected, feature, humanAuthorizationProfile{humanCodeSource: true})
}

// NewFeatureWithPublicHumanAuthorization adds the same original browser
// session and consent routes to the explicitly selected mixed Basic/none
// code/refresh profile. The public client ID supplies no browser authority.
func NewFeatureWithPublicHumanAuthorization(ctx context.Context, c FeatureConfig, selected HumanAuthorizationConfig) (identityhttp.Feature, error) {
	return NewFeatureWithPublicAuthorization(ctx, c, selected, PublicAuthorizationOptions{})
}

// NewFeatureWithPublicSilentAuthorization additionally selects prompt=none
// for the managed public openid issuer. Configure the native owner's bounded
// approval reuse before enabling it. This route never creates a session,
// renews consent or substitutes an interaction for the native silent outcome.
func NewFeatureWithPublicSilentAuthorization(ctx context.Context, c FeatureConfig, selected HumanAuthorizationConfig) (identityhttp.Feature, error) {
	return NewFeatureWithPublicAuthorization(ctx, c, selected, PublicAuthorizationOptions{Silent: true})
}

// NewFeatureWithPublicAuthorization composes shared public and Basic browser
// routes with the selected OpenID prompt options. Fresh authentication relies
// on a real new password session from the application and the original
// protected native continuation, not a session created by OAuth.
func NewFeatureWithPublicAuthorization(ctx context.Context, c FeatureConfig, selected HumanAuthorizationConfig, options PublicAuthorizationOptions) (identityhttp.Feature, error) {
	selection, err := newAccountSelectionHTTPProfile(options.AccountSelection)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	feature, err := NewFeatureWithPublicCode(ctx, c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newHumanAuthorizationFeature(ctx, c, selected, feature, humanAuthorizationProfile{
		public: true, silent: options.Silent, fresh: options.FreshAuthentication,
		selection: selection,
	})
}

func newHumanAuthorizationFeature(ctx context.Context, c FeatureConfig, selected HumanAuthorizationConfig, feature identityhttp.Feature, profile humanAuthorizationProfile) (identityhttp.Feature, error) {
	cookie, err := selected.SessionCookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	metadata, err := c.Service.DiscoveryOauth(ctx, oauth.DiscoveryOauthRequest{})
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	native := metadata.Metadata
	authMethods := []string{"client_secret_basic"}
	if profile.public {
		authMethods = append(authMethods, "none")
	}
	if native.AuthorizationEndpoint != native.Issuer+"/oauth2/authorize" || !slices.Contains(native.ScopesSupported, "openid") || !slices.Equal(native.TokenEndpointAuthMethodsSupported, authMethods) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	issuer := native.Issuer
	issuerURL, err := url.Parse(issuer)
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	issuerHost := issuerURL.Hostname()
	if strings.Contains(issuerHost, ":") {
		issuerHost = "[" + issuerHost + "]"
	}
	tenantSelected := false
	for _, binding := range c.Network.TenantHosts {
		tenantSelected = tenantSelected || binding.Host == issuerHost
	}
	if !tenantSelected {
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
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(issuer)}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	rate, err := transport.NewRate(transport.RateConfig(c.Rate), issuer)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	ops := feature.Operations()
	for _, action := range []string{"authorize", "continue"} {
		h, err := newHumanAuthorizationHandler(c, action, cookie.Name, issuer, network, decoder, origins, csrf, rate, profile)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFBoundOrigin, RefererFallback: identityhttp.RefererFallbackDeny}
		if action == "continue" {
			policy = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "oauth-server", OperationID: "identity.oauth-server." + action, Handler: h, CSRF: policy, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = humanAuthorizationWire(action, cookie.Name, issuer, profile)
		ops = append(ops, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: feature.ID(), Operations: ops})
}

type humanAuthorizationInput struct {
	facts     identityhttp.NetworkFacts
	authorize oauth.AuthorizeRequest
	resume    oauth.ContinueRequest
	prelogin  *oauth.AuthorizationPreloginContinueRequest
}

func (humanAuthorizationInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.humanAuthorizationInput(redacted)"))
}
func (humanAuthorizationInput) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (humanAuthorizationInput) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func newHumanAuthorizationHandler(c FeatureConfig, action, cookieName, issuer string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, origins *identityhttp.OriginGuard, csrf *identityhttp.CSRFDecoder, rate *transport.Rate, profile humanAuthorizationProfile) (http.Handler, error) {
	method := http.MethodGet
	if action == "continue" {
		method = http.MethodPost
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[humanAuthorizationInput]{MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (humanAuthorizationInput, error) {
			var in humanAuthorizationInput
			if r == nil || r.URL == nil || r.URL.Path != "/oauth2/"+action || r.URL.RawPath != "" {
				return in, transport.Failure{Status: 404, Code: "invalid_request"}
			}
			if r.Method != method {
				return in, transport.Failure{Status: 405, Code: "invalid_request"}
			}
			if r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
				return in, oauth.ErrInvalidRequest
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return in, oauth.ErrInvalidRequest
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Scheme() != "https" || facts.Origin() != issuer || facts.Realm() != identityhttp.RealmTenant {
				return in, transport.Failure{Status: 421, Code: "invalid_request"}
			}
			in.facts = facts
			if action == "authorize" {
				// OAuth authorization navigation may omit sender Origin. Only
				// the exact trusted destination is authority here; a supplied
				// sender must still pass the ordinary exact-origin owner.
				for name := range r.Header {
					if strings.EqualFold(name, "Origin") {
						if _, err := origins.Check(r); err != nil {
							return in, err
						}
					}
					if strings.EqualFold(name, "Content-Type") || strings.EqualFold(name, "X-CSRF-Token") {
						return in, oauth.ErrInvalidRequest
					}
				}
				if r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody {
					return in, oauth.ErrInvalidRequest
				}
			} else if r.URL.RawQuery != "" {
				return in, oauth.ErrInvalidRequest
			}
			if retry, err := rate.AdmitBrowserAuthorization(r.Context(), facts); err != nil {
				return in, transport.RateFailure(retry, err)
			}
			required := identityhttp.HeaderOptional
			if action == "continue" {
				required = identityhttp.HeaderRequired
			}
			bearer, _, err := decoder.CookieBearer(r, cookieName, required)
			if err != nil {
				return in, oauth.ErrInvalidRequest
			}
			if action == "authorize" {
				fields, err := decoder.Query(r)
				if err != nil {
					return in, oauth.ErrInvalidRequest
				}
				parse := oauth.ParseAuthorizationQueryWithOIDC
				if profile.humanCodeSource && !slices.Contains(strings.Fields(fields.Get("scope")), "openid") {
					parse = oauth.ParseAuthorizationQuery
				}
				request, err := parse(fields.Encode())
				openid := slices.Contains(request.Scopes, "openid")
				humanCodeSource := profile.humanCodeSource && !openid
				silent := profile.silent && request.Prompt == "none" && openid
				fresh := profile.fresh && (request.Prompt == "login" || oauth.OIDCLoginConsentPrompt(request.Prompt)) && openid
				selection := profile.selection != nil && request.Prompt == "select_account" && openid && profile.selection.admitsAge(request.MaxAge)
				if err != nil || request.Prompt != "consent" && !humanCodeSource && !silent && !fresh && !selection {
					return in, oauth.ErrInvalidRequest
				}
				in.authorize = oauth.AuthorizeRequest{TenantID: facts.TenantID(), Session: bearer, Request: request, Network: facts.ClientIP().String()}
				if selection {
					in.authorize.AccountSelection, err = profile.selection.browser(r, facts, issuer)
					if err != nil {
						return in, err
					}
				}
				return in, nil
			}
			token, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
			if err != nil {
				return in, err
			}
			body, err := decodeHumanContinuationProfile(decoder, r, profile.selection != nil, profile.prelogin != nil)
			if err != nil {
				return in, err
			}
			if body.AuthorizeContext != "" {
				flow, err := authorizationPreloginCookie(decoder, r)
				if err != nil {
					return in, err
				}
				in.prelogin = &oauth.AuthorizationPreloginContinueRequest{TenantID: facts.TenantID(), ClientID: body.ClientID, Context: body.AuthorizeContext,
					Cookie: flow, Session: bearer, Origin: issuer, CSRF: token, Network: facts.ClientIP().String()}
				return in, nil
			}
			in.resume = oauth.ContinueRequest{TenantID: facts.TenantID(), Session: bearer, CSRF: token, ClientID: body.ClientID, Continuation: body.Continuation, Origin: issuer, Network: facts.ClientIP().String(), Approve: *body.Approve, Scopes: body.Scopes}
			in.resume.AccountSelection, err = profile.selection.choice(decoder, r, facts, issuer, body)
			if err != nil {
				return in, err
			}
			in.resume.Session, err = profile.selection.freshChoice(decoder, r, bearer, in.resume.AccountSelection)
			if err != nil {
				return in, err
			}
			return in, nil
		},
		// Native Authorize/Continue performs current session admission and the
		// protected effect together. No preliminary cookie read is a principal.
		Authenticate: func(_ *http.Request, in humanAuthorizationInput) (humanAuthorizationInput, error) { return in, nil },
		Admit:        func(r *http.Request, _ humanAuthorizationInput) error { return r.Context().Err() },
		Handle: func(w http.ResponseWriter, r *http.Request, in humanAuthorizationInput) {
			var out oauth.AuthorizeResult
			var err error
			if in.prelogin != nil {
				out, err = profile.prelogin.native.Authorize(r.Context(), *in.prelogin)
				writeHumanAuthorization(w, r, c.Now(), false, profile, out, err)
				return
			}
			if action == "authorize" {
				if profile.humanCodeSource && !slices.Contains(in.authorize.Request.Scopes, "openid") {
					out, err = c.Service.AuthorizeHumanCodeSource(r.Context(), in.authorize)
				} else {
					out, err = c.Service.Authorize(r.Context(), in.authorize)
				}
				if profile.prelogin != nil && err == nil && out.Outcome == oauth.LoginRequired && strings.HasPrefix(in.authorize.Request.ClientID, oauth.ManagedClientPrefix) {
					profile.prelogin.begin(w, r, c.Now, issuer, in.authorize, in.facts)
					return
				}
				if in.authorize.Request.Prompt == "none" {
					writeSilentHumanAuthorization(w, r, c.Now(), issuer, in.authorize.Request, out, err)
					return
				}
			} else {
				out, err = c.Service.Continue(r.Context(), in.resume)
			}
			writeHumanAuthorization(w, r, c.Now(), action == "authorize", profile, out, err)
		},
		Reject: func(w http.ResponseWriter, r *http.Request, err error) { rejectHumanAuthorization(w, r, method, err) },
	})
}

type humanContinuationBody struct {
	ClientID, Continuation string
	AuthorizeContext       string
	Approve                *bool
	Scopes                 []string
	SelectionSlot          *uint8
	SelectionSessionID     string
}

func decodeHumanContinuation(decoder *identityhttp.RequestDecoder, r *http.Request) (humanContinuationBody, error) {
	return decodeHumanContinuationSelected(decoder, r, false)
}

func decodeHumanContinuationSelected(decoder *identityhttp.RequestDecoder, r *http.Request, selection bool) (humanContinuationBody, error) {
	return decodeHumanContinuationProfile(decoder, r, selection, false)
}

func decodeHumanContinuationProfile(decoder *identityhttp.RequestDecoder, r *http.Request, selection, prelogin bool) (humanContinuationBody, error) {
	var body humanContinuationBody
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	if err != nil {
		return body, oauth.ErrInvalidRequest
	}
	for name, raw := range fields {
		if string(raw) == "null" {
			return humanContinuationBody{}, oauth.ErrInvalidRequest
		}
		switch name {
		case "client_id":
			err = json.Unmarshal(raw, &body.ClientID)
		case "continuation":
			err = json.Unmarshal(raw, &body.Continuation)
		case "authorize_context":
			if !prelogin {
				return humanContinuationBody{}, oauth.ErrInvalidRequest
			}
			err = json.Unmarshal(raw, &body.AuthorizeContext)
			if err == nil && !authorizationContextText(body.AuthorizeContext) {
				return humanContinuationBody{}, oauth.ErrInvalidRequest
			}
		case "approve":
			err = json.Unmarshal(raw, &body.Approve)
		case "scopes":
			err = json.Unmarshal(raw, &body.Scopes)
		case "selection_slot":
			if !selection {
				return humanContinuationBody{}, oauth.ErrInvalidRequest
			}
			err = json.Unmarshal(raw, &body.SelectionSlot)
		case "selection_session_id":
			if !selection {
				return humanContinuationBody{}, oauth.ErrInvalidRequest
			}
			err = json.Unmarshal(raw, &body.SelectionSessionID)
		default:
			return humanContinuationBody{}, oauth.ErrInvalidRequest
		}
		if err != nil {
			return humanContinuationBody{}, oauth.ErrInvalidRequest
		}
	}
	if len(body.ClientID) == 0 || len(body.ClientID) > 128 {
		return humanContinuationBody{}, oauth.ErrInvalidRequest
	}
	if body.AuthorizeContext != "" {
		if len(fields) != 2 {
			return humanContinuationBody{}, oauth.ErrInvalidRequest
		}
		return body, nil
	}
	if body.Approve == nil {
		return humanContinuationBody{}, oauth.ErrInvalidRequest
	}
	if _, err := oauth.ParseToken(body.Continuation); err != nil {
		return humanContinuationBody{}, oauth.ErrInvalidRequest
	}
	return body, nil
}

func rejectHumanAuthorization(w http.ResponseWriter, _ *http.Request, method string, err error) {
	var origin identityhttp.OriginError
	var csrf identityhttp.CSRFError
	failure := transport.ProtocolError(err)
	if errors.As(err, &origin) || errors.As(err, &csrf) {
		failure = transport.Failure{Status: 403, Code: "origin_or_csrf_denied"}
	}
	if failure.Status == 405 {
		w.Header().Set("Allow", method)
	}
	if failure.Retry > 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(int64((min(max(failure.Retry, time.Second), time.Hour)+time.Second-1)/time.Second), 10))
	}
	transport.WriteJSON(w, failure.Status, struct {
		Error string `json:"error"`
	}{failure.Code})
}

func writeHumanAuthorization(w http.ResponseWriter, r *http.Request, now time.Time, initial bool, profile humanAuthorizationProfile, out oauth.AuthorizeResult, err error) {
	method := http.MethodPost
	if initial {
		method = http.MethodGet
	}
	if err != nil {
		if (profile.fresh || profile.selection != nil && profile.selection.immediateFreshness) && !initial && r.Context().Err() == nil && errors.Is(err, oauth.ErrLoginRequired) {
			// A still-current but older session cannot complete the original
			// native interaction. No code, deadline or continuation is reissued.
			transport.WriteJSON(w, http.StatusForbidden, struct {
				Error string `json:"error"`
			}{"login_required"})
			return
		}
		rejectHumanAuthorization(w, r, method, err)
		return
	}
	if r.Context().Err() != nil || now.IsZero() {
		rejectHumanAuthorization(w, r, method, oauth.ErrUnavailable)
		return
	}
	if out.Outcome == oauth.LoginRequired && initial {
		transport.WriteJSON(w, http.StatusOK, struct {
			Outcome string `json:"outcome"`
		}{"login_required"})
		return
	}
	freshLogin := profile.fresh && (out.Request.Prompt == "login" || oauth.OIDCLoginConsentPrompt(out.Request.Prompt)) && slices.Contains(out.Request.Scopes, "openid")
	selection := profile.selection != nil && out.Request.Prompt == "select_account" && profile.selection.admitsAge(out.Request.MaxAge) && slices.Contains(out.Request.Scopes, "openid")
	humanCodeSource := profile.humanCodeSource && len(out.Request.Scopes) > 0 && !slices.Contains(out.Request.Scopes, "openid") && out.Request.Prompt == "" && out.Request.Nonce == "" && out.Request.MaxAge == nil
	if out.Request.Prompt != "consent" && !humanCodeSource && !freshLogin && !selection || freshLogin && initial && out.Outcome != oauth.FreshAuthenticationRequired || selection && initial && out.Outcome != oauth.AccountSelectionRequired {
		rejectHumanAuthorization(w, r, method, oauth.ErrUnavailable)
		return
	}
	if humanCodeSource && (out.Outcome == oauth.FreshAuthenticationRequired || initial && out.Outcome != oauth.ConsentRequired) {
		rejectHumanAuthorization(w, r, method, oauth.ErrUnavailable)
		return
	}
	switch out.Outcome {
	case oauth.ConsentRequired, oauth.FreshAuthenticationRequired, oauth.AccountSelectionRequired:
		if !now.Before(out.ExpiresAt) {
			rejectHumanAuthorization(w, r, method, oauth.ErrUnavailable)
			return
		}
		continuation, err := out.Continuation.Reveal()
		if err != nil || r.Context().Err() != nil {
			rejectHumanAuthorization(w, r, method, oauth.ErrUnavailable)
			return
		}
		outcome := "consent_required"
		if out.Outcome == oauth.FreshAuthenticationRequired {
			outcome = "fresh_authentication_required"
		}
		if out.Outcome == oauth.AccountSelectionRequired {
			outcome = "account_selection_required"
		}
		transport.WriteJSON(w, http.StatusOK, struct {
			Outcome      string `json:"outcome"`
			Continuation string `json:"continuation"`
			ExpiresAt    string `json:"expires_at"`
		}{outcome, continuation, out.ExpiresAt.UTC().Format(time.RFC3339Nano)})
	case oauth.AuthorizationRedirect, oauth.AuthorizationDenied:
		if initial || out.Outcome == oauth.AuthorizationRedirect && !now.Before(out.ExpiresAt) {
			rejectHumanAuthorization(w, r, method, oauth.ErrUnavailable)
			return
		}
		writeHumanAuthorizationRedirect(w, r, method, out)
	default:
		rejectHumanAuthorization(w, r, method, oauth.ErrUnavailable)
	}
}

func writeSilentHumanAuthorization(w http.ResponseWriter, r *http.Request, now time.Time, issuer string, request oauth.AuthorizationRequest, out oauth.AuthorizeResult, err error) {
	if err != nil {
		rejectHumanAuthorization(w, r, http.MethodGet, err)
		return
	}
	if r.Context().Err() != nil || now.IsZero() || out.RedirectURI != request.RedirectURI ||
		out.State != request.State || out.Issuer.String() != issuer {
		rejectHumanAuthorization(w, r, http.MethodGet, oauth.ErrUnavailable)
		return
	}
	switch out.Outcome {
	case oauth.AuthorizationProtocolError:
		// Native Location accepts only the closed no-interaction errors, with
		// no code, continuation, or credential lifetime attached.
	case oauth.AuthorizationRedirect:
		if out.Request.Prompt != "none" || !now.Before(out.ExpiresAt) || out.Continuation != (oauth.Token{}) {
			rejectHumanAuthorization(w, r, http.MethodGet, oauth.ErrUnavailable)
			return
		}
	default:
		rejectHumanAuthorization(w, r, http.MethodGet, oauth.ErrUnavailable)
		return
	}
	writeHumanAuthorizationRedirect(w, r, http.MethodGet, out)
}

func writeHumanAuthorizationRedirect(w http.ResponseWriter, r *http.Request, method string, out oauth.AuthorizeResult) {
	location, err := out.Location()
	if err != nil || len(location) > 16384 || r.Context().Err() != nil {
		rejectHumanAuthorization(w, r, method, oauth.ErrUnavailable)
		return
	}
	w.Header().Set("Location", location)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusSeeOther)
}
