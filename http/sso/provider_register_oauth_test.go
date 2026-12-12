package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

const providerRegisterOAuthBody = `{"authorizationEndpoint":"https://idp.example/authorize","tokenEndpoint":"https://idp.example/token","identityEndpoint":"https://idp.example/identity","revocationEndpoint":"https://idp.example/revoke","identityProofPolicy":{"version":4,"issuer":"https://idp.example/Case.Exact","subjectKind":"string","emailVerification":"boolean-claim"},"domains":["one.example","two.example"],"mapping":{"version":2,"subjectClaim":"sub","emailClaim":"email","verifiedEmailClaim":"email_verified"}}`

// The composed native witness covers transactions and keyed recovery. These
// doubles delimit transport custody and the safe projection of native results.
type providerRegisterOAuthTestOwner struct {
	calls   int
	browser ProviderRegisterOIDCBrowser
	request ProviderRegisterOAuthRequest
	result  sso.ProviderRegisterOauthResult
	err     error
	after   func(context.Context)
}

func (o *providerRegisterOAuthTestOwner) RegisterOAuthProvider(ctx context.Context, b ProviderRegisterOIDCBrowser, r ProviderRegisterOAuthRequest) (sso.ProviderRegisterOauthResult, error) {
	o.calls++
	o.browser, o.request = b, r
	if o.after != nil {
		o.after(ctx)
	}
	return o.result, o.err
}

type providerRegisterOAuthTestRate struct {
	operation string
	user      identity.UserID
	facts     identityhttp.NetworkFacts
	err       error
	retry     time.Duration
}

func (*providerRegisterOAuthTestRate) Configured() bool { return true }
func (a *providerRegisterOAuthTestRate) AdmitProviderRegisterOAuth(_ context.Context, facts identityhttp.NetworkFacts, operation string, user identity.UserID) (time.Duration, error) {
	a.operation, a.user, a.facts = operation, user, facts
	return a.retry, a.err
}

func providerRegisterOAuthFixture(t *testing.T) (ProviderRegisterOAuthConfig, *providerRegisterOAuthTestOwner, *providerRegisterOAuthTestRate, func(string) *http.Request) {
	t.Helper()
	c, original, _, request := providerRegisterOIDCFixture(t)
	receipt := original.result.Completion
	receipt.Binding.OperationID = providerRegisterOAuthOperation
	receipt.Binding.SchemaID = "sso-provider-register-oauth-v1"
	receipt.Feature.Operation.OperationID = providerRegisterOAuthOperation
	receipt.Feature.Operation.SchemaID = receipt.Binding.SchemaID
	owner := &providerRegisterOAuthTestOwner{result: sso.ProviderRegisterOauthResult{
		Provider:                     sso.Provider{ID: "configured-provider", OrganizationID: c.TrustedOrganizationID, Protocol: "oauth2", Version: 1, MappingVersion: 2, VerifiedDomains: []string{}},
		VerificationRequirementCount: 2, Completion: receipt,
	}}
	rate := &providerRegisterOAuthTestRate{}
	config := ProviderRegisterOAuthConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: c.Cookie, Sessions: c.Sessions, AdminRate: rate, Owner: owner, TrustedOrganizationID: c.TrustedOrganizationID, Now: c.Now, MaximumDuration: c.MaximumDuration}
	return config, owner, rate, func(body string) *http.Request {
		r := request(body)
		r.URL.Path, r.RequestURI = providerRegisterOAuthPath, providerRegisterOAuthPath
		r.Header.Set("Idempotency-Key", "original-register-oauth")
		return r
	}
}

func providerRegisterOAuthRouter(t *testing.T, c ProviderRegisterOAuthConfig, selected bool) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	services := identityhttp.FeatureServices{}
	if selected {
		feature, err := NewProviderRegisterOAuthFeature(c)
		if err != nil {
			t.Fatal(err)
		}
		services.Features = []identityhttp.Feature{feature}
	}
	ops, err := identityhttp.NewOperationDescriptors(services)
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h, doc
}

func TestProviderRegisterOAuthHTTPOriginalCustodyAndDisabledProjection(t *testing.T) {
	c, owner, rate, request := providerRegisterOAuthFixture(t)
	h, _ := providerRegisterOAuthRouter(t, c, true)
	var first string
	for range 2 {
		r := request(providerRegisterOAuthBody)
		cookie, err := r.Cookie("__Host-identity_session")
		if err != nil {
			t.Fatal(err)
		}
		owner.after = func(ctx context.Context) {
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("native registration received an unbounded context")
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("got %d: %s", w.Code, w.Body.String())
		}
		var result map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if len(result) != 6 || string(result["providerID"]) != `"configured-provider"` || string(result["version"]) != "1" || string(result["enabled"]) != "false" || string(result["mappingVersion"]) != "2" || string(result["verificationRequirementCount"]) != "2" {
			t.Fatalf("unexpected result: %s", w.Body.String())
		}
		var completion directoryCompletion
		if json.Unmarshal(result["completion"], &completion) != nil || completion.CommandID != owner.result.Completion.Binding.CommandID || completion.Outcome != "committed" {
			t.Fatal("lost the original committed command")
		}
		if first != "" && first != w.Body.String() {
			t.Fatal("repeat changed the original native result")
		}
		first = w.Body.String()
		csrf, err := owner.browser.CSRF.Reveal()
		if err != nil || csrf != r.Header.Get("X-CSRF-Token") || owner.browser.Cookie.Token() != cookie.Value {
			t.Fatal("did not preserve the exact original cookie and CSRF custody")
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || strings.Contains(first, "configured-organization") || strings.Contains(first, "idp.example") || strings.Contains(first, "one.example") || strings.Contains(first, cookie.Value) || strings.Contains(first, csrf) {
			t.Fatal("disclosed native configuration, authority or browser custody")
		}
	}
	key, err := identity.NewIdempotencyKey([]byte("original-register-oauth"))
	if err != nil {
		t.Fatal(err)
	}
	wantKey, _ := key.Digest([32]byte{1})
	gotKey, err := owner.request.Key.Digest([32]byte{1})
	if err != nil || gotKey != wantKey {
		t.Fatal("lost the original operation key")
	}
	if owner.request.AuthorizationEndpoint.String() != "https://idp.example/authorize" || owner.request.TokenEndpoint.String() != "https://idp.example/token" || owner.request.IdentityEndpoint.String() != "https://idp.example/identity" || owner.request.RevocationEndpoint.String() != "https://idp.example/revoke" {
		t.Fatal("changed or conflated the original endpoint roles")
	}
	proof, err := owner.request.IdentityProofPolicy.Spec()
	if err != nil || proof.Version != 4 || proof.Issuer != "https://idp.example/Case.Exact" || proof.SubjectKind != sso.OAuthSubjectString || proof.EmailVerification != sso.OAuthEmailBooleanClaim {
		t.Fatal("lost the exact identity-proof policy")
	}
	mapping, err := owner.request.Mapping.Spec()
	if err != nil || mapping.Version != 2 || mapping.SubjectClaim != "sub" || mapping.EmailClaim != "email" || mapping.VerifiedEmailClaim != "email_verified" || !slices.Equal(owner.request.Domains, []string{"one.example", "two.example"}) {
		t.Fatal("changed the original mapping or pending domains")
	}
	if owner.calls != 2 || owner.browser.TenantID != testTenant || owner.browser.Network.String() != "192.0.2.17" || rate.operation != providerRegisterOAuthOperation || rate.user != "directory-owner" || rate.facts.TenantID() != testTenant || rate.facts.ClientIP() != owner.browser.Network {
		t.Fatal("lost mapped browser custody or current canonical administrative quota identity")
	}
}

func TestProviderRegisterOAuthHTTPClosedRequest(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		mutate     func(*http.Request)
		status     int
	}{
		{"missing key", "", func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		{"duplicate key", "", func(r *http.Request) { r.Header.Add("Idempotency-Key", "other") }, 400},
		{"missing cookie", "", func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"missing origin", "", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"untrusted origin", "", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403},
		{"referer fallback", "", func(r *http.Request) { r.Header.Del("Origin"); r.Header.Set("Referer", "https://tenant.example/form") }, 403},
		{"missing csrf", "", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"malformed csrf", "", func(r *http.Request) { r.Header.Set("X-CSRF-Token", "invalid") }, 403},
		{"bearer", "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") }, 400},
		{"query", "", func(r *http.Request) {
			r.URL.RawQuery = "organizationID=other"
			r.RequestURI += "?organizationID=other"
		}, 400},
		{"null body", `null`, nil, 400},
		{"trailing body", providerRegisterOAuthBody + `{}`, nil, 400},
		{"organization", strings.Replace(providerRegisterOAuthBody, `{`, `{"organizationID":"other",`, 1), nil, 400},
		{"command", strings.Replace(providerRegisterOAuthBody, `{`, `{"commandID":"other",`, 1), nil, 400},
		{"credential", strings.Replace(providerRegisterOAuthBody, `{`, `{"clientSecret":"not-accepted",`, 1), nil, 400},
		{"protocol", strings.Replace(providerRegisterOAuthBody, `{`, `{"protocol":"oauth2",`, 1), nil, 400},
		{"discovery", strings.Replace(providerRegisterOAuthBody, `{`, `{"discoveryURL":"https://idp.example/discovery",`, 1), nil, 400},
		{"field alias", strings.Replace(providerRegisterOAuthBody, `"identityEndpoint"`, `"IdentityEndpoint"`, 1), nil, 400},
		{"duplicate field", strings.Replace(providerRegisterOAuthBody, `{`, `{"identityEndpoint":"https://other.example/identity",`, 1), nil, 400},
		{"null proof", strings.Replace(providerRegisterOAuthBody, `"identityProofPolicy":{"version":4,"issuer":"https://idp.example/Case.Exact","subjectKind":"string","emailVerification":"boolean-claim"}`, `"identityProofPolicy":null`, 1), nil, 400},
		{"proof extra", strings.Replace(providerRegisterOAuthBody, `"subjectKind":"string"`, `"subjectKind":"string","authenticated":true`, 1), nil, 400},
		{"proof alias", strings.Replace(providerRegisterOAuthBody, `"subjectKind"`, `"SubjectKind"`, 1), nil, 400},
		{"proof duplicate", strings.Replace(providerRegisterOAuthBody, `"subjectKind":"string"`, `"subjectKind":"string","subjectKind":"positive-integer"`, 1), nil, 400},
		{"numeric subject kind", strings.Replace(providerRegisterOAuthBody, `"subjectKind":"string"`, `"subjectKind":1`, 1), nil, 400},
		{"unknown subject kind", strings.Replace(providerRegisterOAuthBody, `"subjectKind":"string"`, `"subjectKind":"number"`, 1), nil, 400},
		{"unknown verification", strings.Replace(providerRegisterOAuthBody, `"emailVerification":"boolean-claim"`, `"emailVerification":"trusted"`, 1), nil, 400},
		{"zero proof version", strings.Replace(providerRegisterOAuthBody, `"version":4`, `"version":0`, 1), nil, 400},
		{"null mapping", strings.Replace(providerRegisterOAuthBody, `"mapping":{"version":2,"subjectClaim":"sub","emailClaim":"email","verifiedEmailClaim":"email_verified"}`, `"mapping":null`, 1), nil, 400},
		{"zero mapping", strings.Replace(providerRegisterOAuthBody, `"version":2`, `"version":0`, 1), nil, 400},
		{"role mapping", strings.Replace(providerRegisterOAuthBody, `"subjectClaim":"sub"`, `"subjectClaim":"sub","roleClaim":"roles"`, 1), nil, 400},
		{"duplicate mapping", strings.Replace(providerRegisterOAuthBody, `"subjectClaim":"sub"`, `"subjectClaim":"sub","subjectClaim":"other"`, 1), nil, 400},
		{"boolean proof without verification claim", strings.Replace(providerRegisterOAuthBody, `,"verifiedEmailClaim":"email_verified"`, ``, 1), nil, 400},
		{"unverified proof with verified claim", strings.Replace(providerRegisterOAuthBody, `"boolean-claim"`, `"unverified"`, 1), nil, 400},
		{"verification claim collides with subject", strings.Replace(providerRegisterOAuthBody, `"verifiedEmailClaim":"email_verified"`, `"verifiedEmailClaim":"sub"`, 1), nil, 400},
		{"noncanonical domain", strings.Replace(providerRegisterOAuthBody, `"one.example"`, `"One.Example"`, 1), nil, 400},
		{"duplicate domain", strings.Replace(providerRegisterOAuthBody, `"two.example"`, `"one.example"`, 1), nil, 400},
		{"empty domains", strings.Replace(providerRegisterOAuthBody, `["one.example","two.example"]`, `[]`, 1), nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, rate, request := providerRegisterOAuthFixture(t)
			h, _ := providerRegisterOAuthRouter(t, c, true)
			body := tc.body
			if body == "" {
				body = providerRegisterOAuthBody
			}
			r := request(body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || owner.calls != 0 || rate.operation != "" {
				t.Fatalf("status=%d native=%d rate=%s: %s", w.Code, owner.calls, rate.operation, w.Body.String())
			}
		})
	}
}

func TestProviderRegisterOAuthHTTPEndpointRolesAndNativeBounds(t *testing.T) {
	t.Run("2048 exact endpoint bytes", func(t *testing.T) {
		c, owner, _, request := providerRegisterOAuthFixture(t)
		const prefix = "https://idp.example/"
		endpoint := prefix + strings.Repeat("a", 2048-len(prefix))
		body := strings.Replace(providerRegisterOAuthBody, "https://idp.example/revoke", endpoint, 1)
		h, _ := providerRegisterOAuthRouter(t, c, true)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(body))
		if w.Code != http.StatusOK || owner.calls != 1 || owner.request.RevocationEndpoint.String() != endpoint {
			t.Fatalf("exact native endpoint ceiling was lost: status=%d native=%d", w.Code, owner.calls)
		}
	})
	for _, field := range []string{"authorizationEndpoint", "tokenEndpoint", "identityEndpoint", "revocationEndpoint"} {
		for _, endpoint := range []string{"", "http://idp.example/endpoint", "https://user@idp.example/endpoint", "https://idp.example/endpoint?scope=other", "https://idp.example/endpoint#fragment", "https://idp.example/" + strings.Repeat("a", 2049)} {
			t.Run(field+"/"+fmt.Sprint(len(endpoint))+"/"+url.QueryEscape(endpoint[:min(len(endpoint), 40)]), func(t *testing.T) {
				c, owner, rate, request := providerRegisterOAuthFixture(t)
				var body map[string]any
				if err := json.Unmarshal([]byte(providerRegisterOAuthBody), &body); err != nil {
					t.Fatal(err)
				}
				body[field] = endpoint
				encoded, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				h, _ := providerRegisterOAuthRouter(t, c, true)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, request(string(encoded)))
				if w.Code != 400 || owner.calls != 0 || rate.operation != "" {
					t.Fatalf("status=%d native=%d: %s", w.Code, owner.calls, w.Body.String())
				}
			})
		}
	}
	for _, endpoint := range []string{"https://idp.example/token", "https://IDP.EXAMPLE:443/token", "https://idp.example/authorize"} {
		t.Run("identity must be independent/"+endpoint, func(t *testing.T) {
			c, owner, rate, request := providerRegisterOAuthFixture(t)
			body := strings.Replace(providerRegisterOAuthBody, `"identityEndpoint":"https://idp.example/identity"`, `"identityEndpoint":"`+endpoint+`"`, 1)
			h, _ := providerRegisterOAuthRouter(t, c, true)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(body))
			if w.Code != 400 || owner.calls != 0 || rate.operation != "" {
				t.Fatalf("status=%d native=%d: %s", w.Code, owner.calls, w.Body.String())
			}
		})
	}
}

func FuzzProviderRegisterOAuthDecode(f *testing.F) {
	f.Add(providerRegisterOAuthBody)
	f.Add(`{}`)
	f.Add(`{"identityProofPolicy":null,"domains":null,"mapping":null}`)
	key, err := identity.NewIdempotencyKey([]byte("oauth2-register-fuzz"))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 65536 {
			t.Skip()
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal([]byte(body), &fields) != nil {
			return
		}
		request, err := providerRegisterOAuthDecode(fields, key)
		if err != nil {
			return
		}
		proof, proofErr := request.IdentityProofPolicy.Spec()
		mapping, mappingErr := request.Mapping.Spec()
		if proofErr != nil || proof.Version == 0 || mappingErr != nil || mapping.Version == 0 || request.Key != key || len(request.Domains) < 1 || len(request.Domains) > 128 {
			t.Fatal("successful parse lost typed registration input")
		}
	})
}

func TestProviderRegisterOAuthHTTPExplicitProfilesAndOptionalRevocation(t *testing.T) {
	for _, subject := range []string{"string", "positive-integer"} {
		for _, verification := range []string{"boolean-claim", "unverified"} {
			t.Run(subject+"/"+verification, func(t *testing.T) {
				c, owner, _, request := providerRegisterOAuthFixture(t)
				body := strings.Replace(providerRegisterOAuthBody, `,"revocationEndpoint":"https://idp.example/revoke"`, ``, 1)
				body = strings.Replace(body, `"subjectKind":"string"`, `"subjectKind":"`+subject+`"`, 1)
				body = strings.Replace(body, `"emailVerification":"boolean-claim"`, `"emailVerification":"`+verification+`"`, 1)
				if verification == "unverified" {
					body = strings.Replace(body, `,"verifiedEmailClaim":"email_verified"`, ``, 1)
				}
				h, _ := providerRegisterOAuthRouter(t, c, true)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, request(body))
				if w.Code != 200 || owner.calls != 1 || owner.request.RevocationEndpoint != (url.URL{}) {
					t.Fatalf("status=%d native=%d: %s", w.Code, owner.calls, w.Body.String())
				}
				proof, err := owner.request.IdentityProofPolicy.Spec()
				if err != nil {
					t.Fatal(err)
				}
				wantSubject, wantVerification := sso.OAuthSubjectString, sso.OAuthEmailBooleanClaim
				if subject == "positive-integer" {
					wantSubject = sso.OAuthSubjectPositiveInteger
				}
				if verification == "unverified" {
					wantVerification = sso.OAuthEmailUnverified
				}
				if proof.SubjectKind != wantSubject || proof.EmailVerification != wantVerification {
					t.Fatal("coerced an explicit proof profile")
				}
			})
		}
	}
}

func TestProviderRegisterOAuthHTTPFailureSuppression(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*providerRegisterOAuthTestOwner, *providerRegisterOAuthTestRate)
		status int
	}{
		{"quota", func(_ *providerRegisterOAuthTestOwner, r *providerRegisterOAuthTestRate) {
			r.err, r.retry = identityhttp.ErrRateLimited, 2*time.Second
		}, 429},
		{"quota unavailable", func(_ *providerRegisterOAuthTestOwner, r *providerRegisterOAuthTestRate) {
			r.err = errors.New("private")
		}, 503},
		{"forbidden", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) { o.err = sso.ErrForbidden }, 403},
		{"conflict", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) { o.err = sso.ErrConflict }, 409},
		{"unavailable", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.err = errors.New("private")
		}, 503},
		{"unknown outcome", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Completion.Outcome = identity.CommitOutcomeUnknown
		}, 503},
		{"organization", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Provider.OrganizationID = "other"
		}, 503},
		{"provider receipt mismatch", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Provider.ID = "other"
		}, 503},
		{"protocol", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Provider.Protocol = "oidc"
		}, 503},
		{"enabled", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Provider.Enabled = true
		}, 503},
		{"version", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Provider.Version = 2
		}, 503},
		{"verified domains", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Provider.VerifiedDomains = []string{"one.example"}
		}, 503},
		{"mapping", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Provider.MappingVersion = 3
		}, 503},
		{"requirements", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.VerificationRequirementCount = 1
		}, 503},
		{"tenant", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Completion.Binding.TenantID = "other"
		}, 503},
		{"user", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Completion.Binding.UserID = "other"
		}, 503},
		{"actor", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Completion.Binding.ActorID = "other"
		}, 503},
		{"record", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Completion.Binding.RecordID = "other"
		}, 503},
		{"operation", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Completion.Binding.OperationID = providerRegisterOIDCOperation
		}, 503},
		{"schema", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Completion.Binding.SchemaID = "other"
		}, 503},
		{"before", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Completion.Feature.BeforeVersion = 1
		}, 503},
		{"after", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Completion.Feature.AfterVersion = 2
		}, 503},
		{"receipt", func(o *providerRegisterOAuthTestOwner, _ *providerRegisterOAuthTestRate) {
			o.result.Completion.Feature = nil
		}, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, rate, request := providerRegisterOAuthFixture(t)
			tc.mutate(owner, rate)
			h, _ := providerRegisterOAuthRouter(t, c, true)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerRegisterOAuthBody))
			if w.Code != tc.status || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), "configured-provider") || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
			if strings.HasPrefix(tc.name, "quota") && owner.calls != 0 {
				t.Fatal("quota failure reached native registration")
			}
			if tc.status == 429 && w.Header().Get("Retry-After") != "2" {
				t.Fatal("lost bounded quota retry")
			}
		})
	}
}

func TestProviderRegisterOAuthHTTPCurrentAuthorityAndCancellation(t *testing.T) {
	for _, phase := range []string{"before native", "after native", "canceled"} {
		t.Run(phase, func(t *testing.T) {
			c, owner, rate, request := providerRegisterOAuthFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if phase == "before native" {
				now = now.Add(30 * time.Second)
			}
			owner.after = func(context.Context) {
				if phase == "after native" {
					now = now.Add(30 * time.Second)
				}
				if phase == "canceled" {
					cancel()
				}
			}
			h, _ := providerRegisterOAuthRouter(t, c, true)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerRegisterOAuthBody).WithContext(ctx))
			want := 503
			if phase == "before native" {
				want = 403
				if owner.calls != 0 || rate.operation != "" {
					t.Fatal("expired primary authority reached quota or native registration")
				}
			}
			if w.Code != want || strings.Contains(w.Body.String(), "configured-provider") {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestProviderRegisterOAuthHTTPOpaqueCustodyAndConfiguration(t *testing.T) {
	c, owner, _, request := providerRegisterOAuthFixture(t)
	h, _ := providerRegisterOAuthRouter(t, c, true)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(providerRegisterOAuthBody))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if _, err := json.Marshal(owner.request); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("serialized keyed registration custody", err)
	}
	for _, mutate := range []func(*ProviderRegisterOAuthConfig){
		func(c *ProviderRegisterOAuthConfig) { c.Owner = nil },
		func(c *ProviderRegisterOAuthConfig) { c.Owner = (*providerRegisterOAuthTestOwner)(nil) },
		func(c *ProviderRegisterOAuthConfig) { c.AdminRate = nil },
		func(c *ProviderRegisterOAuthConfig) { c.AdminRate = (*providerRegisterOAuthTestRate)(nil) },
		func(c *ProviderRegisterOAuthConfig) { c.Sessions = nil },
		func(c *ProviderRegisterOAuthConfig) { c.TrustedOrganizationID = "" },
		func(c *ProviderRegisterOAuthConfig) { c.Now = nil },
		func(c *ProviderRegisterOAuthConfig) { c.MaximumDuration = 6 * time.Second },
	} {
		copy := c
		mutate(&copy)
		if _, err := NewProviderRegisterOAuthFeature(copy); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("selected incomplete configuration", err)
		}
	}
}

func TestProviderRegisterOAuthHTTPWireAndDefaultOff(t *testing.T) {
	c, owner, _, request := providerRegisterOAuthFixture(t)
	feature, err := NewProviderRegisterOAuthFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops := feature.Operations()
	if len(ops) != 1 || ops[0].Route.Path != providerRegisterOAuthPath || ops[0].Record.Idempotency != "keyed" || ops[0].Record.RatePolicy != "rate.admin" {
		t.Fatal("wrong canonical registration contract")
	}
	h, document := providerRegisterOAuthRouter(t, c, true)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(providerRegisterOAuthBody))
	var definition, output, doc map[string]any
	if w.Code != 200 || json.Unmarshal(ops[0].Wire.Definition, &definition) != nil || json.Unmarshal(w.Body.Bytes(), &output) != nil || json.Unmarshal(document.JSON(), &doc) != nil {
		t.Fatal("invalid selected wire or HTTP result", w.Code, w.Body.String())
	}
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	properties := body["properties"].(map[string]any)
	if body["additionalProperties"] != false || len(properties) != 7 || !slices.Equal(body["required"].([]any), []any{"authorizationEndpoint", "tokenEndpoint", "identityEndpoint", "identityProofPolicy", "domains", "mapping"}) {
		t.Fatal("open or different registration wire")
	}
	proof := properties["identityProofPolicy"].(map[string]any)
	proofProperties := proof["properties"].(map[string]any)
	if proof["additionalProperties"] != false || len(proofProperties) != 4 || !slices.Equal(proof["required"].([]any), []any{"version", "issuer", "subjectKind", "emailVerification"}) {
		t.Fatal("open or incomplete identity-proof policy")
	}
	if !slices.Equal(proofProperties["subjectKind"].(map[string]any)["enum"].([]any), []any{"string", "positive-integer"}) || !slices.Equal(proofProperties["emailVerification"].(map[string]any)["enum"].([]any), []any{"unverified", "boolean-claim"}) {
		t.Fatal("wire does not document explicit stable proof profiles")
	}
	for _, endpoint := range []string{"authorizationEndpoint", "tokenEndpoint", "identityEndpoint", "revocationEndpoint"} {
		if properties[endpoint].(map[string]any)["maxLength"] != float64(2048) {
			t.Fatal("wire/native endpoint bound mismatch", endpoint)
		}
	}
	if properties["mapping"].(map[string]any)["additionalProperties"] != false {
		t.Fatal("open attribute mapping")
	}
	parameters := definition["parameters"].([]any)
	if len(parameters) != 1 || parameters[0].(map[string]any)["name"] != "Idempotency-Key" || parameters[0].(map[string]any)["required"] != true {
		t.Fatal("wire lost required original key")
	}
	result := definition["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if result["additionalProperties"] != false || len(result["properties"].(map[string]any)) != 6 || len(output) != 6 {
		t.Fatal("open registration result")
	}
	for _, field := range result["required"].([]any) {
		if _, present := output[field.(string)]; !present {
			t.Fatal("missing documented output", field)
		}
	}
	completion := output["completion"].(map[string]any)
	if len(completion) != 2 || completion["outcome"] != "committed" || len(doc["paths"].(map[string]any)) != 1 || !strings.Contains(string(document.JSON()), `"operationId":"identity.sso.provider.register-oauth"`) {
		t.Fatal("selected wire exposed more than the bounded registration outcome")
	}
	off, offDocument := providerRegisterOAuthRouter(t, c, false)
	w = httptest.NewRecorder()
	off.ServeHTTP(w, request(providerRegisterOAuthBody))
	if w.Code != 404 || owner.calls != 1 || json.Unmarshal(offDocument.JSON(), &doc) != nil || len(doc["paths"].(map[string]any)) != 0 {
		t.Fatal("unselected OAuth registration was available or advertised")
	}
}
