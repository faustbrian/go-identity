package ssohttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

const providerUpdateOIDCBody = `{"providerID":"configured-provider","expectedVersion":3,"configuration":{"protocol":"oidc","issuer":"https://idp.example","authorizationEndpoint":"https://idp.example/authorize","tokenEndpoint":"https://idp.example/token","jwksURI":"https://idp.example/keys"},"mapping":{"version":2,"subjectClaim":"sub","emailClaim":"email"}}`

// These doubles delimit transport proof; native authorization, atomic writes
// and original-key recovery are exercised by the composed native-owner witness.
type providerUpdateTestOwner struct {
	calls   int
	request ProviderUpdateRequest
	browser ProviderUpdateBrowser
	result  sso.ProviderUpdateResult
	err     error
}

func (o *providerUpdateTestOwner) UpdateProvider(_ context.Context, b ProviderUpdateBrowser, r ProviderUpdateRequest) (sso.ProviderUpdateResult, error) {
	o.calls++
	o.browser, o.request = b, r
	return o.result, o.err
}

type providerUpdateTestRate struct {
	operation string
	user      identity.UserID
	err       error
	after     time.Duration
}

func (*providerUpdateTestRate) Configured() bool { return true }
func (a *providerUpdateTestRate) AdmitProviderUpdate(_ context.Context, _ identityhttp.NetworkFacts, operation string, user identity.UserID) (time.Duration, error) {
	a.operation, a.user = operation, user
	return a.after, a.err
}

func providerUpdateFixture(t *testing.T) (ProviderUpdateConfig, *providerUpdateTestOwner, *providerUpdateTestRate, func(string) *http.Request) {
	t.Helper()
	c, directory, _, cookie, csrf := directoryHTTPFixture(t)
	c.Network.Limits.MaximumFields = 32
	c.Network.Limits.MaximumBodyBytes = 32768
	c.Network.Limits.MaximumDecodedBytes = 32768
	receipt := directory.receipt(providerUpdateOperation, directory.completion, 3)
	receipt.Binding.RecordID = "configured-provider"
	owner := &providerUpdateTestOwner{result: sso.ProviderUpdateResult{Provider: sso.Provider{ID: "configured-provider", OrganizationID: "configured-organization", Protocol: "oidc", Version: 4, MappingVersion: 2, VerifiedDomains: []string{}}, Completion: receipt}}
	rate := &providerUpdateTestRate{}
	config := ProviderUpdateConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: c.Cookie, Sessions: c.Sessions, AdminRate: rate, Owner: owner, Now: c.Now, MaximumDuration: c.MaximumDuration}
	request := func(body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/v1/sso/provider/update", strings.NewReader(body))
		r.Host, r.TLS, r.RemoteAddr = "tenant.example", &tls.ConnectionState{}, "192.0.2.17:32100"
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: cookie})
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://tenant.example")
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Idempotency-Key", "original-provider-update")
		return r
	}
	return config, owner, rate, request
}

func providerUpdateRouter(t *testing.T, c ProviderUpdateConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	f, err := NewProviderUpdateFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h, doc
}

func TestProviderUpdateHTTPOriginalCustodyAndSafeResult(t *testing.T) {
	c, owner, rate, request := providerUpdateFixture(t)
	h, document := providerUpdateRouter(t, c)
	if !strings.Contains(string(document.JSON()), `"operationId":"identity.sso.provider.update"`) {
		t.Fatal("missing selected operation")
	}
	var first string
	for range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(providerUpdateOIDCBody))
		if w.Code != 200 {
			t.Fatalf("got %d: %s", w.Code, w.Body.String())
		}
		if first != "" && first != w.Body.String() {
			t.Fatal("retry changed original projection")
		}
		first = w.Body.String()
		var result map[string]json.RawMessage
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result) != 4 || string(result["providerID"]) != `"configured-provider"` || string(result["version"]) != "4" || string(result["mappingVersion"]) != "2" {
			t.Fatalf("unsafe projection: %s", w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || strings.Contains(first, "configured-organization") || strings.Contains(first, "idp.example") {
			t.Fatal("disclosed native authority or configuration")
		}
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-provider-update"))
	wantKey, _ := key.Digest([32]byte{1})
	gotKey, _ := owner.request.Key.Digest([32]byte{1})
	if gotKey != wantKey || owner.request.ProviderID != "configured-provider" || owner.request.ExpectedVersion != 3 || owner.browser.Cookie.Token() == "" || owner.browser.CSRF == (session.CSRFToken{}) || owner.browser.TenantID != testTenant || owner.browser.Network.String() != "192.0.2.17" || rate.operation != providerUpdateOperation || rate.user != "directory-owner" {
		t.Fatal("lost original browser/request or current quota identity")
	}
	if _, err := owner.request.Configuration.StaticOIDC(); err != nil {
		t.Fatal(err)
	}
}

func TestProviderUpdateHTTPRejectsBeforeNativeWork(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		mutate func(*http.Request)
		status int
	}{
		{"missing key", "", func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		{"duplicate key", "", func(r *http.Request) { r.Header.Add("Idempotency-Key", "other") }, 400},
		{"bearer", "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") }, 400},
		{"cookie", "", func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"origin", "", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403},
		{"csrf", "", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"tenant", "", func(r *http.Request) { r.Host = "other.example" }, 403},
		{"query", "", func(r *http.Request) { r.URL.RawQuery = "providerID=other" }, 400},
		{"credentials", strings.Replace(providerUpdateOIDCBody, `"protocol":"oidc"`, `"protocol":"oidc","clientSecret":"forbidden"`, 1), nil, 400},
		{"command", strings.Replace(providerUpdateOIDCBody, `"expectedVersion":3`, `"expectedVersion":3,"commandID":"forbidden"`, 1), nil, 400},
		{"organization", strings.Replace(providerUpdateOIDCBody, `"expectedVersion":3`, `"expectedVersion":3,"organizationID":"other"`, 1), nil, 400},
		{"version zero", strings.Replace(providerUpdateOIDCBody, `"expectedVersion":3`, `"expectedVersion":0`, 1), nil, 400},
		{"version overflow", strings.Replace(providerUpdateOIDCBody, `"expectedVersion":3`, `"expectedVersion":18446744073709551615`, 1), nil, 400},
		{"null claim", strings.Replace(providerUpdateOIDCBody, `"emailClaim":"email"`, `"emailClaim":null`, 1), nil, 400},
		{"case alias", strings.Replace(providerUpdateOIDCBody, `"providerID"`, `"ProviderID"`, 1), nil, 400},
		{"duplicate", strings.Replace(providerUpdateOIDCBody, `"providerID":"configured-provider"`, `"providerID":"configured-provider","providerID":"other"`, 1), nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, rate, request := providerUpdateFixture(t)
			h, _ := providerUpdateRouter(t, c)
			body := tc.body
			if body == "" {
				body = providerUpdateOIDCBody
			}
			r := request(body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || owner.calls != 0 || rate.operation != "" {
				t.Fatalf("status=%d native=%d rate=%s body=%s", w.Code, owner.calls, rate.operation, w.Body.String())
			}
		})
	}
}

func TestProviderUpdateHTTPRateAndOwnerFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*providerUpdateTestOwner, *providerUpdateTestRate)
		status int
		native int
	}{
		{"quota", func(_ *providerUpdateTestOwner, r *providerUpdateTestRate) {
			r.err = identityhttp.ErrRateLimited
			r.after = 2 * time.Second
		}, 429, 0},
		{"quota unavailable", func(_ *providerUpdateTestOwner, r *providerUpdateTestRate) { r.err = errors.New("private") }, 503, 0},
		{"forbidden", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) { o.err = sso.ErrForbidden }, 403, 1},
		{"conflict", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) { o.err = sso.ErrConflict }, 409, 1},
		{"unknown", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) {
			o.result.Completion.Outcome = identity.CommitOutcomeUnknown
		}, 503, 1},
		{"foreign tenant", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) {
			o.result.Completion.Binding.TenantID = "other"
		}, 503, 1},
		{"foreign user", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) {
			o.result.Completion.Binding.UserID = "other"
		}, 503, 1},
		{"foreign provider", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) { o.result.Provider.ID = "other" }, 503, 1},
		{"enabled", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) { o.result.Provider.Enabled = true }, 503, 1},
		{"version", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) { o.result.Provider.Version = 5 }, 503, 1},
		{"protocol", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) { o.result.Provider.Protocol = "saml" }, 503, 1},
		{"mapping", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) { o.result.Provider.MappingVersion = 9 }, 503, 1},
		{"foreign operation", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) {
			o.result.Completion.Binding.OperationID = directoryStart
		}, 503, 1},
		{"foreign actor", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) {
			o.result.Completion.Binding.ActorID = "other"
		}, 503, 1},
		{"before version", func(o *providerUpdateTestOwner, _ *providerUpdateTestRate) {
			o.result.Completion.Feature.BeforeVersion = 2
		}, 503, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, o, rate, request := providerUpdateFixture(t)
			tc.mutate(o, rate)
			h, _ := providerUpdateRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerUpdateOIDCBody))
			if w.Code != tc.status || o.calls != tc.native || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "configured-provider") {
				t.Fatalf("status=%d calls=%d: %s", w.Code, o.calls, w.Body.String())
			}
			if tc.status == 429 && w.Header().Get("Retry-After") != "2" {
				t.Fatal("missing audited quota retry")
			}
		})
	}
}

func TestProviderUpdateHTTPOAuth2AndClosedProfiles(t *testing.T) {
	const oauth = `{"providerID":"configured-provider","expectedVersion":3,"configuration":{"protocol":"oauth2","authorizationEndpoint":"https://idp.example/authorize","tokenEndpoint":"https://idp.example/token","identityEndpoint":"https://idp.example/identity","revocationEndpoint":"https://idp.example/revoke"},"mapping":{"version":2,"subjectClaim":"sub"}}`
	c, owner, _, request := providerUpdateFixture(t)
	owner.result.Provider.Protocol = "oauth2"
	h, _ := providerUpdateRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(oauth))
	if w.Code != 200 {
		t.Fatalf("OAuth2 got %d: %s", w.Code, w.Body.String())
	}
	spec, err := owner.request.Configuration.StaticOAuth2()
	if err != nil || spec.IdentityEndpoint.String() != "https://idp.example/identity" || spec.RevocationEndpoint.String() != "https://idp.example/revoke" {
		t.Fatal("lost static OAuth2 selection")
	}
	for _, sample := range []struct{ name, body string }{
		{"OIDC discovery", strings.Replace(providerUpdateOIDCBody, `"protocol":"oidc"`, `"protocol":"oidc","discoveryURL":"https://idp.example/discovery"`, 1)},
		{"certificate", strings.Replace(providerUpdateOIDCBody, `"protocol":"oidc"`, `"protocol":"oidc","certificate":"forbidden"`, 1)},
		{"enabled", strings.Replace(providerUpdateOIDCBody, `"expectedVersion":3`, `"expectedVersion":3,"enabled":true`, 1)},
		{"rotation", strings.Replace(providerUpdateOIDCBody, `"expectedVersion":3`, `"expectedVersion":3,"overlapPolicy":{}`, 1)},
		{"SAML", strings.Replace(providerUpdateOIDCBody, `"protocol":"oidc"`, `"protocol":"saml"`, 1)},
		{"OAuth2 proof", strings.Replace(oauth, `"protocol":"oauth2"`, `"protocol":"oauth2","proofPolicy":"unverified"`, 1)},
		{"OAuth2 issuer", strings.Replace(oauth, `"protocol":"oauth2"`, `"protocol":"oauth2","issuer":"other"`, 1)},
		{"OAuth2 null revoke", strings.Replace(oauth, `"revocationEndpoint":"https://idp.example/revoke"`, `"revocationEndpoint":null`, 1)},
		{"OAuth2 empty revoke", strings.Replace(oauth, `"revocationEndpoint":"https://idp.example/revoke"`, `"revocationEndpoint":""`, 1)},
		{"OAuth2 identity token alias", strings.Replace(oauth, `"identityEndpoint":"https://idp.example/identity"`, `"identityEndpoint":"https://idp.example/token"`, 1)},
		{"claim roles", strings.Replace(oauth, `"subjectClaim":"sub"`, `"subjectClaim":"sub","roleClaim":"roles"`, 1)},
		{"null configuration", strings.Replace(providerUpdateOIDCBody, `{"protocol":"oidc","issuer":"https://idp.example","authorizationEndpoint":"https://idp.example/authorize","tokenEndpoint":"https://idp.example/token","jwksURI":"https://idp.example/keys"}`, `null`, 1)},
	} {
		t.Run(sample.name, func(t *testing.T) {
			before := owner.calls
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(sample.body))
			if w.Code != 400 || owner.calls != before {
				t.Fatalf("got %d, native delta %d: %s", w.Code, owner.calls-before, w.Body.String())
			}
		})
	}
}

func TestProviderUpdateHTTPAuthorityExpiresAndCancellation(t *testing.T) {
	for _, sample := range []struct {
		name    string
		prepare func(*ProviderUpdateConfig, *http.Request)
	}{
		{"observation expired", func(c *ProviderUpdateConfig, _ *http.Request) {
			original := c.Now()
			c.Now = func() time.Time { return original.Add(time.Minute) }
		}},
		{"session CSRF age expired", func(c *ProviderUpdateConfig, _ *http.Request) {
			original := c.Now()
			c.Now = func() time.Time { return original.Add(25 * time.Hour) }
		}},
		{"canceled", func(_ *ProviderUpdateConfig, r *http.Request) {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			*r = *r.WithContext(ctx)
		}},
	} {
		t.Run(sample.name, func(t *testing.T) {
			c, owner, _, request := providerUpdateFixture(t)
			r := request(providerUpdateOIDCBody)
			sample.prepare(&c, r)
			h, _ := providerUpdateRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == 200 || owner.calls != 0 {
				t.Fatalf("expired/canceled authority reached owner: status=%d calls=%d", w.Code, owner.calls)
			}
		})
	}
}

func TestProviderUpdateHTTPConstructorAndOriginalCustodyRedaction(t *testing.T) {
	c, _, _, _ := providerUpdateFixture(t)
	for _, mutate := range []func(*ProviderUpdateConfig){
		func(c *ProviderUpdateConfig) { c.Owner = nil },
		func(c *ProviderUpdateConfig) { var owner *providerUpdateTestOwner; c.Owner = owner },
		func(c *ProviderUpdateConfig) { c.AdminRate = nil },
		func(c *ProviderUpdateConfig) { c.Sessions = nil },
		func(c *ProviderUpdateConfig) { c.Now = nil },
		func(c *ProviderUpdateConfig) { c.TrustedOrigins = nil },
		func(c *ProviderUpdateConfig) { c.MaximumDuration = 0 },
	} {
		copy := c
		mutate(&copy)
		if _, err := NewProviderUpdateFeature(copy); err == nil {
			t.Fatal("accepted missing required authority")
		}
	}
	browser := ProviderUpdateBrowser{TenantID: "private-tenant"}
	if _, err := json.Marshal(browser); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("browser custody serialized")
	}
	if strings.Contains(fmt.Sprintf("%+v", browser), "private-tenant") {
		t.Fatal("browser facts leaked into diagnostics")
	}
}

func FuzzProviderUpdateWire(f *testing.F) {
	f.Add(providerUpdateOIDCBody)
	f.Add(`{"providerID":"configured-provider","expectedVersion":3,"configuration":null,"mapping":null}`)
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 32768 {
			return
		}
		var body map[string]json.RawMessage
		if json.Unmarshal([]byte(input), &body) != nil {
			return
		}
		r, protocol, err := providerUpdateDecode(body, identity.IdempotencyKey{})
		if err != nil {
			return
		}
		if !directoryProviderID(sso.ProviderID(r.ProviderID)) || r.ExpectedVersion == 0 || r.ExpectedVersion == ^uint64(0) {
			t.Fatal("invalid provider/version accepted")
		}
		if _, err := r.Mapping.Spec(); err != nil {
			t.Fatal("invalid mapping accepted")
		}
		switch protocol {
		case "oidc":
			if _, err := r.Configuration.StaticOIDC(); err != nil {
				t.Fatal(err)
			}
		case "oauth2":
			if _, err := r.Configuration.StaticOAuth2(); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("unsupported profile accepted")
		}
	})
}

func TestProviderUpdateHTTPSelectsSAMLProfileExplicitly(t *testing.T) {
	const samlBody = `{"providerID":"configured-provider","expectedVersion":3,"configuration":{"protocol":"saml","redirectEndpoint":"https://idp.example/saml/redirect?tenant=enterprise"},"mapping":{"version":2,"subjectClaim":"name_id"}}`
	serve := func(t *testing.T, selected bool, body string) (*httptest.ResponseRecorder, *providerUpdateTestOwner) {
		t.Helper()
		c, owner, _, request := providerUpdateFixture(t)
		c.SAML = selected
		owner.result.Provider.Protocol = "saml"
		h, _ := providerUpdateRouter(t, c)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(body))
		return w, owner
	}
	if w, owner := serve(t, false, samlBody); w.Code != 400 || owner.calls != 0 {
		t.Fatal("unselected route accepted the SAML update profile", w.Code)
	}
	w, owner := serve(t, true, samlBody)
	if w.Code != 200 || owner.calls != 1 {
		t.Fatalf("selected route refused the SAML update profile: %d %s", w.Code, w.Body.String())
	}
	if endpoint, err := owner.request.Configuration.StaticSAML(); err != nil || endpoint.RedirectEndpoint != "https://idp.example/saml/redirect?tenant=enterprise" {
		t.Fatal("selected route lost the exact SAML Redirect endpoint", err)
	}
	for name, body := range map[string]string{
		"certificates": strings.Replace(samlBody, `"protocol":"saml"`, `"protocol":"saml","signingCertificates":["AQID"]`, 1),
		"entity":       strings.Replace(samlBody, `"protocol":"saml"`, `"protocol":"saml","entityID":"urn:other"`, 1),
		"missing":      strings.Replace(samlBody, `,"redirectEndpoint":"https://idp.example/saml/redirect?tenant=enterprise"`, ``, 1),
		"http":         strings.Replace(samlBody, `https://idp.example/saml`, `http://idp.example/saml`, 1),
		"saml query":   strings.Replace(samlBody, `tenant=enterprise`, `SAMLRequest=x`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if w, owner := serve(t, true, body); w.Code != 400 || owner.calls != 0 {
				t.Fatal("selected route accepted SAML trust material or an invalid endpoint", w.Code)
			}
		})
	}
	for _, selected := range []bool{false, true} {
		wire := string(providerUpdateWire("__Host-identity_session", selected).Definition)
		if strings.Contains(wire, `"const":"saml"`) != selected {
			t.Fatal("published update schema does not match the SAML selection", selected)
		}
	}
}
