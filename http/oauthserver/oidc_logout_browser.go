package oauthserverhttp

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const logoutArrivalPath = "/oauth2/end-session"

// OIDCLogoutConfig supplies the issuer's original Lax session and synchronizer
// cookies and the existing envelope service for non-authorizing continuation.
// The envelope service must retain keys over the short continuation lifetime.
// Now must match the native owner's clock. All dependencies are borrowed.
type OIDCLogoutConfig struct {
	SessionCookie            session.CookiePolicy
	CSRFCookie               session.CSRFCookiePolicy
	Continuation             *envelope.Service
	ContinuationKeyReference string
	Now                      func() time.Time
}

func (OIDCLogoutConfig) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprint(f, "oauthserverhttp.OIDCLogoutConfig(redacted)")
}

// NewOIDCReadFeatureWithLogout selects the three read operations and normal
// GET/form POST RP logout with issuer confirmation under one canonical owner.
// Only an issued hint and the original session can terminate that session.
func NewOIDCReadFeatureWithLogout(ctx context.Context, c OIDCReadFeatureConfig, logout OIDCLogoutConfig) (identityhttp.Feature, error) {
	return newOIDCReadFeature(ctx, c, []string{"public"}, []string{"openid"}, &logout)
}

// NewPublicOIDCReadFeatureWithLogout selects the managed public browser profile
// and its issuer-local RP logout. The supplied protocol features must implement
// Basic and none as advertised by native discovery; introspection stays off.
// Logout uses the same issued hint, current original session, and explicit
// issuer-origin confirmation as the confidential profile.
func NewPublicOIDCReadFeatureWithLogout(ctx context.Context, c OIDCReadFeatureConfig, logout OIDCLogoutConfig) (identityhttp.Feature, error) {
	return newOIDCReadWithAuthentication(ctx, c, []string{"public"}, []string{"openid"}, []string{"client_secret_basic", "none"}, &logout)
}

type logoutBrowserRoute struct {
	method, path, operation string
	confirm                 bool
}

type logoutBrowserInput struct {
	facts        identityhttp.NetworkFacts
	raw, carried string
	session      auth.BearerCredential
	csrf         session.CSRFToken
}

func (logoutBrowserInput) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprint(f, "oauthserverhttp.logoutBrowserInput(redacted)")
}

func oidcLogoutOperations(c OIDCReadFeatureConfig, config OIDCLogoutConfig, issuer string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, rate *transport.Rate) ([]identityhttp.OperationDescriptor, error) {
	credential, err := config.SessionCookie.DeletionAttributes()
	csrfCookie, csrfErr := config.CSRFCookie.DeletionAttributes()
	if err != nil || csrfErr != nil || credential.Name == csrfCookie.Name || credential.SameSite != http.SameSiteLaxMode || csrfCookie.SameSite != http.SameSiteLaxMode ||
		config.Continuation == nil || config.ContinuationKeyReference == "" || len(config.ContinuationKeyReference) > 256 || config.Now == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(issuer)}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf"})
	if err != nil {
		return nil, err
	}
	owner := logoutBrowserOwner{service: c.Service, network: network, decoder: decoder, rate: rate, csrf: csrf, credential: credential, csrfCookie: csrfCookie, now: config.Now,
		continuation: logoutContinuation{secrets: config.Continuation, key: config.ContinuationKeyReference, issuer: issuer}, maxURL: int(c.Network.Limits.MaximumURLBytes)}
	routes := []logoutBrowserRoute{
		{http.MethodGet, logoutArrivalPath, "identity.oauth-server.end-session", false},
		{http.MethodPost, logoutArrivalPath, "identity.oauth-server.end-session-form", false},
		{http.MethodPost, logoutConfirmPath, "identity.oauth-server.end-session-continue", true},
	}
	operations := make([]identityhttp.OperationDescriptor, 0, len(routes))
	for _, route := range routes {
		handler, err := owner.handler(route, c.MaximumDuration)
		if err != nil {
			return nil, err
		}
		mode := identityhttp.CSRFBoundOrigin
		if route.confirm {
			mode = identityhttp.CSRFExactOrigin // DecodeCSRF additionally requires the original form token.
		}
		operation, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "oauth-server/oidc", OperationID: route.operation, Handler: handler,
			CSRF: identityhttp.CSRFPolicy{Mode: mode, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 32768})
		if err != nil {
			return nil, err
		}
		operation.Wire = oidcLogoutWire(route)
		operations = append(operations, operation)
	}
	return operations, nil
}

type logoutBrowserOwner struct {
	service                *oidc.Service
	network                *identityhttp.NetworkResolver
	decoder                *identityhttp.RequestDecoder
	rate                   *transport.Rate
	csrf                   *identityhttp.CSRFDecoder
	credential, csrfCookie http.Cookie
	now                    func() time.Time
	continuation           logoutContinuation
	maxURL                 int
}

func (o logoutBrowserOwner) handler(route logoutBrowserRoute, maximum time.Duration) (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[logoutBrowserInput]{MaximumDuration: maximum,
		Decode:       func(r *http.Request) (logoutBrowserInput, error) { return o.decode(route, r) },
		Authenticate: func(_ *http.Request, in logoutBrowserInput) (logoutBrowserInput, error) { return in, nil },
		Admit:        func(r *http.Request, _ logoutBrowserInput) error { return r.Context().Err() },
		Handle: func(w http.ResponseWriter, r *http.Request, in logoutBrowserInput) {
			logoutBrowserHeaders(w)
			if route.confirm {
				o.confirm(w, r, in)
				return
			}
			o.arrive(w, r, in, route.method)
		},
		Reject: func(w http.ResponseWriter, r *http.Request, err error) {
			logoutBrowserHeaders(w)
			rejectHumanAuthorization(w, r, route.method, err)
		},
	})
}

func (o logoutBrowserOwner) decode(route logoutBrowserRoute, r *http.Request) (logoutBrowserInput, error) {
	var in logoutBrowserInput
	if r == nil || r.URL == nil || r.URL.Path != route.path || r.URL.RawPath != "" {
		return in, transport.Failure{Status: 404, Code: "invalid_request"}
	}
	if r.Method != route.method {
		return in, transport.Failure{Status: 405, Code: "invalid_request"}
	}
	if r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 ||
		(r.Method == http.MethodPost && r.URL.RawQuery != "") {
		return in, oauth.ErrInvalidRequest
	}
	for name := range r.Header {
		if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Proxy-Authorization") || strings.EqualFold(name, "X-CSRF-Token") ||
			(r.Method == http.MethodGet && strings.EqualFold(name, "Content-Type")) {
			return in, oauth.ErrInvalidRequest
		}
	}
	if _, _, err := o.decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return in, oauth.ErrInvalidRequest
	}
	facts, err := o.network.Resolve(r)
	if err != nil || facts.Scheme() != "https" || facts.Origin() != o.continuation.issuer || facts.Realm() != identityhttp.RealmTenant {
		return in, transport.Failure{Status: 421, Code: "invalid_request"}
	}
	if retry, err := o.rate.AdmitBrowserAuthorization(r.Context(), facts); err != nil {
		return in, transport.RateFailure(retry, err)
	}
	in.facts = facts
	if route.confirm {
		return o.decodeConfirmation(r, in)
	}
	if r.Method == http.MethodPost {
		fields, err := o.decoder.Form(r)
		if err != nil {
			return in, oauth.ErrInvalidRequest
		}
		in.raw = fields.Encode()
		return in, nil
	}
	if r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody {
		return in, oauth.ErrInvalidRequest
	}
	fields, err := o.decoder.Query(r)
	if err != nil {
		return in, oauth.ErrInvalidRequest
	}
	if !fields.Has("continue") {
		in.raw = fields.Encode()
		return in, nil
	}
	if len(fields) != 1 || fields.Get("continue") == "" {
		return in, oauth.ErrInvalidRequest
	}
	in.carried = fields.Get("continue")
	if _, _, err = o.decoder.CookieBearer(r, o.credential.Name, identityhttp.HeaderRequired); err != nil {
		return in, oauth.ErrAccessDenied
	}
	stored, _, err := o.decoder.CookieBearer(r, o.csrfCookie.Name, identityhttp.HeaderRequired)
	if err != nil {
		return in, oauth.ErrAccessDenied
	}
	in.csrf, err = session.ParseCSRFToken(stored.Token())
	if err != nil {
		return in, oauth.ErrAccessDenied
	}
	return in, nil
}

func (o logoutBrowserOwner) decodeConfirmation(r *http.Request, in logoutBrowserInput) (logoutBrowserInput, error) {
	token, fields, err := identityhttp.DecodeCSRF(o.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return in, err
	}
	if len(fields) != 1 || fields.Get("continuation") == "" {
		return in, oauth.ErrInvalidRequest
	}
	in.session, _, err = o.decoder.CookieBearer(r, o.credential.Name, identityhttp.HeaderRequired)
	if err != nil {
		return in, oauth.ErrAccessDenied
	}
	in.csrf, in.carried = token, fields.Get("continuation")
	return in, nil
}

func (o logoutBrowserOwner) arrive(w http.ResponseWriter, r *http.Request, in logoutBrowserInput, method string) {
	if in.carried == "" {
		token, err := o.continuation.seal(r.Context(), string(in.facts.TenantID()), in.raw, o.now())
		location := logoutArrivalPath + "?continue=" + token
		if err != nil || r.Context().Err() != nil || len(location) > o.maxURL {
			if err == nil {
				err = oauth.ErrInvalidRequest
			}
			rejectHumanAuthorization(w, r, method, err)
			return
		}
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	if _, err := o.continuation.open(r.Context(), string(in.facts.TenantID()), in.carried, o.now()); err != nil {
		rejectHumanAuthorization(w, r, method, err)
		return
	}
	var page bytes.Buffer
	if err := writeLogoutConfirmation(&page, in.carried, in.csrf); err != nil || r.Context().Err() != nil {
		rejectHumanAuthorization(w, r, method, oauth.ErrUnavailable)
		return
	}
	// Fetch's Origin-header algorithm turns a document's no-referrer form POST
	// Origin into null. strict-origin retains it on HTTPS without the query.
	w.Header().Set("Referrer-Policy", "strict-origin")
	// Some browsers also apply form-action after a form's 303. The template's
	// action is fixed to this issuer; the successful native redirect is HTTPS.
	w.Header().Set("Content-Security-Policy", logoutBrowserCSP+"; form-action https:")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(page.Bytes())
}

func (o logoutBrowserOwner) confirm(w http.ResponseWriter, r *http.Request, in logoutBrowserInput) {
	deny := func(err error) { rejectHumanAuthorization(w, r, http.MethodPost, err) }
	parameters, err := o.continuation.open(r.Context(), string(in.facts.TenantID()), in.carried, o.now())
	if err != nil {
		deny(err)
		return
	}
	location, err := logoutRedirectLocation(parameters)
	if err != nil {
		deny(err)
		return
	}
	out, err := o.service.EndSession(r.Context(), oidc.EndSessionRequest{TenantID: in.facts.TenantID(), Session: in.session, CSRF: in.csrf, Parameters: parameters.EndSessionParameters,
		Origin: in.facts.Origin(), Network: in.facts.ClientIP().String()})
	if err != nil {
		deny(err)
		return
	}
	if out.Validate() != nil || out.Completion.Replayed || out.DeleteCookie == nil || out.DeleteCookie.String() != o.credential.String() || r.Context().Err() != nil || !o.now().Before(out.ValidUntil) ||
		(out.Outcome != oauth.EndSessionRedirect && out.Outcome != oauth.EndSessionLocalOnly) ||
		(out.Outcome == oauth.EndSessionRedirect && (out.RedirectURI != parameters.PostLogoutRedirectURI || out.State != parameters.State)) ||
		(out.Outcome == oauth.EndSessionLocalOnly && location != "") {
		deny(oauth.ErrUnavailable)
		return
	}
	http.SetCookie(w, out.DeleteCookie)
	http.SetCookie(w, &o.csrfCookie)
	if out.Outcome == oauth.EndSessionRedirect {
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

const logoutBrowserCSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"

func logoutBrowserHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", logoutBrowserCSP+"; form-action 'none'")
}

// Compute before mutation so a conflicting RP state argument cannot leave a
// committed logout without delivery. The native result must authorize the
// unchanged registered target before this wire projection can be emitted.
func logoutRedirectLocation(input logoutContinuationInput) (string, error) {
	target := input.PostLogoutRedirectURI
	if target == "" || !input.stateSupplied {
		return target, nil
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return "", oauth.ErrInvalidRequest
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil || query.Has("state") {
		return "", oauth.ErrInvalidRequest
	}
	stateField := url.Values{"state": {input.State}}.Encode()
	if parsed.RawQuery != "" {
		return target + "&" + stateField, nil
	}
	return strings.TrimSuffix(target, "?") + "?" + stateField, nil
}
