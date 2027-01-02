package oauthhttp

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// Each shared security refusal is pure, so these rows reach every clause
// directly, one clause per row, beside a positive control.

func TestW3PProviderRateAdmissionRefusesEveryUnadmittedResult(t *testing.T) {
	limiterFailure := errors.New("limiter failure")
	for name, tc := range map[string]struct {
		result identityhttp.AuthRateResult
		err    error
		want   error
	}{
		"allowed control":                {result: identityhttp.AuthRateResult{Allowed: true}},
		"limiter error":                  {err: limiterFailure, want: limiterFailure},
		"rate limited":                   {result: identityhttp.AuthRateResult{RetryAfter: time.Minute}, err: identityhttp.ErrRateLimited, want: identityhttp.ErrRateLimited},
		"neither allowed nor an error":   {want: identityhttp.ErrRateUnavailable},
		"retry without allowed or error": {result: identityhttp.AuthRateResult{RetryAfter: time.Minute}, want: identityhttp.ErrRateUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			if got := providerRateAdmission(tc.result, tc.err); got != tc.want {
				t.Fatal("the rate admission refusal was not pinned", got, tc.want)
			}
		})
	}
}

func TestW3PProviderRateRefusalCarriesRetryAfter(t *testing.T) {
	limiterFailure := errors.New("limiter failure")
	if err := providerRateRefusal(identityhttp.AuthRateResult{Allowed: true}, nil); err != nil {
		t.Fatal("an allowed admission was refused", err)
	}
	var limited providerRateFailure
	if err := providerRateRefusal(identityhttp.AuthRateResult{RetryAfter: 30 * time.Second}, identityhttp.ErrRateLimited); !errors.As(err, &limited) || limited.retry != 30*time.Second {
		t.Fatal("a limited admission did not carry its Retry-After", err)
	}
	if err := providerRateRefusal(identityhttp.AuthRateResult{}, limiterFailure); err != limiterFailure {
		t.Fatal("a limiter error was not passed on", err)
	}
	if err := providerRateRefusal(identityhttp.AuthRateResult{}, nil); err != identityhttp.ErrRateUnavailable {
		t.Fatal("an admission neither allowed nor an error was not unavailable", err)
	}
}

func TestW3PSessionUserInRefusesEveryForeignBinding(t *testing.T) {
	verified := session.SessionSpec{TenantID: "tenant-a", UserID: "user-a", Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified}}
	if spec, ok := sessionUserIn(verified, nil, "tenant-a"); !ok || spec.UserID != "user-a" || spec.TenantID != "tenant-a" {
		t.Fatal("the session's own tenant was refused")
	}
	anonymous := verified
	anonymous.Authentication.Kind = session.AuthenticationAnonymous
	for name, tc := range map[string]struct {
		spec session.SessionSpec
		err  error
	}{
		"bindings error": {spec: verified, err: session.ErrInvalidPolicy},
		"foreign tenant": {spec: func() session.SessionSpec { s := verified; s.TenantID = "tenant-b"; return s }()},
		"anonymous":      {spec: anonymous},
	} {
		t.Run(name, func(t *testing.T) {
			if spec, ok := sessionUserIn(tc.spec, tc.err, "tenant-a"); ok || spec != (session.SessionSpec{}) {
				t.Fatal("a foreign session binding was admitted", name)
			}
		})
	}
}

func TestW3PCookieCredentialRefusesAnUnparsedOrZeroToken(t *testing.T) {
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	if credential, err := cookieCredential(token, nil); err != nil || credential.Kind() != session.CredentialCookie {
		t.Fatal("a parsed token did not build a cookie credential", err)
	}
	for name, tc := range map[string]struct {
		token session.Token
		err   error
	}{
		"parse error": {token: token, err: session.ErrInvalidToken},
		"zero token":  {},
	} {
		t.Run(name, func(t *testing.T) {
			var forbidden identity.ForbiddenError
			if credential, err := cookieCredential(tc.token, tc.err); !errors.As(err, &forbidden) || credential != (session.Credential{}) {
				t.Fatal("a credential was admitted without a parsed token", name, err)
			}
		})
	}
}

func TestW3PUserCallerRefusesAContextTheAuthorizerRefuses(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.FixedZone("x", 3600))
	resource := authorization.Resource{Type: "identity.account", ID: "account-a"}
	caller, err := userCaller(7, "tenant-a", "user-a", providerAccessTokenOperation, resource, now)
	if err != nil || caller.PolicyRevision != 7 || caller.Request.Tenant != "tenant-a" || caller.Request.Subject.Kind != authorization.SubjectUser || caller.Request.Subject.ID != "user-a" || caller.Request.Action != providerAccessTokenOperation || caller.Request.Resource.Type != resource.Type || caller.Request.Resource.ID != resource.ID || !caller.Request.Environment.Time.Equal(now) || caller.Request.Environment.Time.Location() != time.UTC {
		t.Fatal("a valid caller was not built exactly", err)
	}
	for name, tc := range map[string]struct {
		revision authorization.Revision
		user     identity.UserID
	}{
		"zero revision": {user: "user-a"},
		"no subject":    {revision: 7},
	} {
		t.Run(name, func(t *testing.T) {
			if caller, err := userCaller(tc.revision, "tenant-a", tc.user, providerAccessTokenOperation, resource, now); err != identityhttp.ErrUnavailable || caller.PolicyRevision != 0 {
				t.Fatal("an invalid caller was not unavailable", name, err)
			}
		})
	}
}

func TestW3PSigninCallbackRequestRefusesWhatTheOwnerRefuses(t *testing.T) {
	profile := oauth.ProviderProfile{ID: "configured", Version: 1, Issuer: "https://issuer.example", ClientID: "client", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", RedirectURI: "https://app.example/v1/oauth/callback", ClientAuthentication: oauth.PublicClient, Scopes: []string{"openid"}, Algorithms: []string{"ES256"}, ResponseMode: "query", PKCEMethod: "S256", NonceRequired: true, StateBytes: 32, NonceBytes: 32, Timeout: time.Second, ClockSkew: time.Minute, MaxResponseBytes: 65536, MaxTokenBytes: 16384, MaxCodeBytes: 4096}
	callback, err := oauth.NewTokenCallback(profile, strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	defer callback.Destroy()
	flowToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	flowWire, err := flowToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	flow := bearerauth.NewBearerCredential(flowWire)
	request, err := signinCallbackRequest(callback, "tenant-a", flow, "https://app.example", "203.0.113.7", "device-a")
	if err != nil || request.TenantID != "tenant-a" || request.Origin != "https://app.example" || request.Network != "203.0.113.7" || request.Device != "device-a" || request.FlowCookie.Token() != flow.Token() {
		t.Fatal("a valid signin callback request was not built exactly", err)
	}
	for name, change := range map[string]func(tenant *identity.TenantID, origin, network, device *string){
		"empty tenant":   func(tenant *identity.TenantID, _, _, _ *string) { *tenant = "" },
		"http origin":    func(_ *identity.TenantID, origin, _, _ *string) { *origin = "http://app.example" },
		"zoned network":  func(_ *identity.TenantID, _, network, _ *string) { *network = "fe80::1%eth0" },
		"missing device": func(_ *identity.TenantID, _, _, device *string) { *device = "" },
	} {
		t.Run(name, func(t *testing.T) {
			tenant, origin, network, device := identity.TenantID("tenant-a"), "https://app.example", "203.0.113.7", "device-a"
			change(&tenant, &origin, &network, &device)
			var native *oauth.Error
			if request, err := signinCallbackRequest(callback, tenant, flow, origin, network, device); !errors.As(err, &native) || native.Kind() != oauth.InvalidInput || request.TenantID != "" {
				t.Fatal("an invalid signin callback request was admitted", name, err)
			}
		})
	}
}

func w3pCookiePolicies(t *testing.T) (session.CookiePolicy, session.CSRFCookiePolicy, session.RememberPolicy) {
	t.Helper()
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_csrf", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.PersistentSession, session.LifetimeConfig{Default: session.PersistentSession, AbsoluteTTL: 24 * time.Hour, IdleTTL: time.Hour, RefreshAfter: 10 * time.Minute, FreshFor: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return cookie, csrf, remember
}

func TestW3PDeliveryCookieAttributesRefuseEitherPolicy(t *testing.T) {
	cookie, csrf, remember := w3pCookiePolicies(t)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	expires := now.Add(time.Hour)
	authentication, synchronizer, err := deliveryCookieAttributes(cookie, csrf, remember, now, expires)
	if err != nil || authentication.Name != "__Host-identity_session" || !authentication.HttpOnly || synchronizer.Name != "__Host-identity_csrf" || synchronizer.HttpOnly {
		t.Fatal("valid policies did not build both delivery cookies", err)
	}
	for name, tc := range map[string]struct {
		cookie session.CookiePolicy
		csrf   session.CSRFCookiePolicy
	}{
		"session cookie policy refuses": {csrf: csrf},
		"CSRF cookie policy refuses":    {cookie: cookie},
	} {
		t.Run(name, func(t *testing.T) {
			authentication, synchronizer, err := deliveryCookieAttributes(tc.cookie, tc.csrf, remember, now, expires)
			if !errors.Is(err, session.ErrInvalidPolicy) || authentication.Name != "" || synchronizer.Name != "" {
				t.Fatal("a refusing cookie policy still built delivery cookies", name, err)
			}
		})
	}
}

func TestW3PRevealedTokensMustReparse(t *testing.T) {
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	csrfToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfWire, err := csrfToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := revealedSessionToken(wire, nil); err != nil || got != wire {
		t.Fatal("a canonical session token was refused", err)
	}
	if got, err := revealedCSRFToken(csrfWire, nil); err != nil || got != csrfWire {
		t.Fatal("a canonical CSRF token was refused", err)
	}
	for name, tc := range map[string]struct {
		reveal func(string, error) (string, error)
		wire   string
		err    error
	}{
		"session reveal error":  {reveal: revealedSessionToken, wire: wire, err: session.ErrTokenAlreadyRevealed},
		"session wire unparsed": {reveal: revealedSessionToken, wire: wire + "="},
		"CSRF reveal error":     {reveal: revealedCSRFToken, wire: csrfWire, err: session.ErrInvalidCSRF},
		"CSRF wire unparsed":    {reveal: revealedCSRFToken, wire: csrfWire[:42]},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := tc.reveal(tc.wire, tc.err); err != identityhttp.ErrUnavailable || got != "" {
				t.Fatal("an unparsed revealed token was passed on", name, err)
			}
		})
	}
}

func TestW3PMFAHandoffCookieRefusesAShortLifetimeOrInvalidValue(t *testing.T) {
	token := "cap1." + strings.Repeat("a", 40)
	cookie, err := mfaHandoffCookie(token, 60)
	if err != nil || cookie != MFAHandoffCookie+"="+token+"; Path="+MFAHandoffPath+"; Max-Age=60; HttpOnly; Secure; SameSite=Lax" {
		t.Fatal("a valid handoff cookie was not rendered exactly", cookie, err)
	}
	for name, tc := range map[string]struct {
		token  string
		maxAge int
	}{
		"lifetime under a second": {token: token},
		"invalid cookie value":    {token: token + "\"", maxAge: 60},
	} {
		t.Run(name, func(t *testing.T) {
			if cookie, err := mfaHandoffCookie(tc.token, tc.maxAge); err != identityhttp.ErrUnavailable || cookie != "" {
				t.Fatal("an invalid handoff cookie was rendered", name, err)
			}
		})
	}
}
