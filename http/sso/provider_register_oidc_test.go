package ssohttp

import (
	"context"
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

const providerRegisterOIDCBody = `{"issuer":"https://idp.example","staticMetadata":{"issuer":"https://idp.example","authorizationEndpoint":"https://idp.example/authorize","tokenEndpoint":"https://idp.example/token","jwksURI":"https://idp.example/keys"},"domains":["one.example","two.example"],"mapping":{"version":2,"subjectClaim":"sub","emailClaim":"email"}}`

// Native transaction, authorization and keyed recovery are covered by the
// composed owner witness; these doubles delimit the transport contract.
type providerRegisterOIDCTestOwner struct {
	calls   int
	browser ProviderRegisterOIDCBrowser
	request ProviderRegisterOIDCRequest
	result  sso.ProviderRegisterOidcResult
	err     error
	after   func(context.Context)
}

func (o *providerRegisterOIDCTestOwner) RegisterOIDCProvider(ctx context.Context, b ProviderRegisterOIDCBrowser, r ProviderRegisterOIDCRequest) (sso.ProviderRegisterOidcResult, error) {
	o.calls++
	o.browser, o.request = b, r
	if o.after != nil {
		o.after(ctx)
	}
	return o.result, o.err
}

type providerRegisterOIDCTestRate struct {
	operation string
	user      identity.UserID
	err       error
	retry     time.Duration
}

func (*providerRegisterOIDCTestRate) Configured() bool { return true }
func (a *providerRegisterOIDCTestRate) AdmitProviderRegisterOIDC(_ context.Context, _ identityhttp.NetworkFacts, op string, user identity.UserID) (time.Duration, error) {
	a.operation, a.user = op, user
	return a.retry, a.err
}

func providerRegisterOIDCFixture(t *testing.T) (ProviderRegisterOIDCConfig, *providerRegisterOIDCTestOwner, *providerRegisterOIDCTestRate, func(string) *http.Request) {
	t.Helper()
	c, original, _, request := providerEnableFixture(t)
	c.Network.Limits.MaximumFields = 256
	c.Network.Limits.MaximumBodyBytes = 65536
	c.Network.Limits.MaximumDecodedBytes = 65536
	receipt := original.result.Completion
	receipt.Binding.OperationID = providerRegisterOIDCOperation
	receipt.Binding.SchemaID = "sso-provider-register-oidc-v1"
	receipt.Feature.Operation.OperationID = providerRegisterOIDCOperation
	receipt.Feature.Operation.SchemaID = receipt.Binding.SchemaID
	receipt.Feature.BeforeVersion, receipt.Feature.AfterVersion = 0, 1
	owner := &providerRegisterOIDCTestOwner{result: sso.ProviderRegisterOidcResult{Provider: sso.Provider{ID: "configured-provider", OrganizationID: "configured-organization", Protocol: "oidc", Version: 1, MappingVersion: 2, VerifiedDomains: []string{}}, VerificationRequirementCount: 2, Completion: receipt}}
	rate := &providerRegisterOIDCTestRate{}
	config := ProviderRegisterOIDCConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: c.Cookie, Sessions: c.Sessions, AdminRate: rate, Owner: owner, TrustedOrganizationID: c.TrustedOrganizationID, Now: c.Now, MaximumDuration: c.MaximumDuration}
	return config, owner, rate, func(body string) *http.Request {
		r := request(body)
		r.URL.Path, r.RequestURI = providerRegisterOIDCPath, providerRegisterOIDCPath
		r.Header.Set("Idempotency-Key", "original-register-oidc")
		return r
	}
}

func providerRegisterOIDCRouter(t *testing.T, c ProviderRegisterOIDCConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	f, err := NewProviderRegisterOIDCFeature(c)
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

func TestProviderRegisterOIDCHTTPOriginalCustodyAndDisabledProjection(t *testing.T) {
	c, o, rate, request := providerRegisterOIDCFixture(t)
	h, _ := providerRegisterOIDCRouter(t, c)
	var first string
	for range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(providerRegisterOIDCBody))
		if w.Code != 200 {
			t.Fatalf("got %d: %s", w.Code, w.Body.String())
		}
		var result map[string]json.RawMessage
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result) != 6 || string(result["providerID"]) != `"configured-provider"` || string(result["version"]) != "1" || string(result["enabled"]) != "false" || string(result["mappingVersion"]) != "2" || string(result["verificationRequirementCount"]) != "2" {
			t.Fatalf("unexpected result: %s", w.Body.String())
		}
		if first != "" && first != w.Body.String() {
			t.Fatal("repeat changed original result")
		}
		first = w.Body.String()
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || strings.Contains(first, "configured-organization") || strings.Contains(first, "idp.example") || strings.Contains(first, "one.example") {
			t.Fatal("unexpected disclosure")
		}
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-register-oidc"))
	want, _ := key.Digest([32]byte{1})
	got, _ := o.request.Key.Digest([32]byte{1})
	metadata, err := o.request.StaticMetadata.Spec()
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := o.request.Mapping.Spec()
	if err != nil {
		t.Fatal(err)
	}
	if got != want || o.request.Issuer != "https://idp.example" || metadata.Issuer != o.request.Issuer || metadata.AuthorizationEndpoint != "https://idp.example/authorize" || metadata.TokenEndpoint != "https://idp.example/token" || metadata.JWKSURI != "https://idp.example/keys" || strings.Join(o.request.Domains, ",") != "one.example,two.example" || mapping.Version != 2 || mapping.SubjectClaim != "sub" || mapping.EmailClaim != "email" || o.browser.Cookie.Token() == "" || o.browser.CSRF == (session.CSRFToken{}) || o.browser.TenantID != testTenant || o.browser.Network.String() != "192.0.2.17" || rate.operation != providerRegisterOIDCOperation || rate.user != "directory-owner" {
		t.Fatal("lost original typed request, browser custody or quota identity")
	}
}

func TestProviderRegisterOIDCHTTPClosedRequest(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		mutate     func(*http.Request)
		status     int
	}{
		{"missing key", "", func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		{"duplicate key", "", func(r *http.Request) { r.Header.Add("Idempotency-Key", "other") }, 400},
		{"cookie", "", func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"origin", "", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"csrf", "", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"bearer", "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") }, 400},
		{"query", "", func(r *http.Request) {
			r.URL.RawQuery = "organizationID=other"
			r.RequestURI += "?organizationID=other"
		}, 400},
		{"organization", strings.Replace(providerRegisterOIDCBody, `"issuer":"https://idp.example"`, `"organizationID":"other","issuer":"https://idp.example"`, 1), nil, 400},
		{"command", strings.Replace(providerRegisterOIDCBody, `"issuer":"https://idp.example"`, `"commandID":"other","issuer":"https://idp.example"`, 1), nil, 400},
		{"discovery", strings.Replace(providerRegisterOIDCBody, `"issuer":"https://idp.example"`, `"discoveryURL":"https://idp.example/discovery","issuer":"https://idp.example"`, 1), nil, 400},
		{"protocol", strings.Replace(providerRegisterOIDCBody, `"staticMetadata":{`, `"staticMetadata":{"protocol":"oidc",`, 1), nil, 400},
		{"credential", strings.Replace(providerRegisterOIDCBody, `"staticMetadata":{`, `"staticMetadata":{"clientSecret":"not-accepted",`, 1), nil, 400},
		{"nested duplicate", strings.Replace(providerRegisterOIDCBody, `"subjectClaim":"sub"`, `"subjectClaim":"sub","subjectClaim":"other"`, 1), nil, 400},
		{"nested alias", strings.Replace(providerRegisterOIDCBody, `"jwksURI"`, `"JWKSURI"`, 1), nil, 400},
		{"issuer mismatch", strings.Replace(providerRegisterOIDCBody, `"staticMetadata":{"issuer":"https://idp.example"`, `"staticMetadata":{"issuer":"https://other.example"`, 1), nil, 400},
		{"null metadata", strings.Replace(providerRegisterOIDCBody, `"staticMetadata":{"issuer":"https://idp.example","authorizationEndpoint":"https://idp.example/authorize","tokenEndpoint":"https://idp.example/token","jwksURI":"https://idp.example/keys"}`, `"staticMetadata":null`, 1), nil, 400},
		{"zero mapping", strings.Replace(providerRegisterOIDCBody, `"version":2`, `"version":0`, 1), nil, 400},
		{"role mapping", strings.Replace(providerRegisterOIDCBody, `"subjectClaim":"sub"`, `"subjectClaim":"sub","roleClaim":"roles"`, 1), nil, 400},
		{"noncanonical domain", strings.Replace(providerRegisterOIDCBody, `"one.example"`, `"One.Example"`, 1), nil, 400},
		{"duplicate domain", strings.Replace(providerRegisterOIDCBody, `"two.example"`, `"one.example"`, 1), nil, 400},
		{"empty domains", strings.Replace(providerRegisterOIDCBody, `["one.example","two.example"]`, `[]`, 1), nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, o, rate, request := providerRegisterOIDCFixture(t)
			h, _ := providerRegisterOIDCRouter(t, c)
			body := tc.body
			if body == "" {
				body = providerRegisterOIDCBody
			}
			r := request(body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || o.calls != 0 || rate.operation != "" {
				t.Fatalf("status=%d native=%d rate=%s: %s", w.Code, o.calls, rate.operation, w.Body.String())
			}
		})
	}
}

func TestProviderRegisterOIDCHTTPFailureSuppression(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*providerRegisterOIDCTestOwner, *providerRegisterOIDCTestRate)
		status int
	}{
		{"quota", func(_ *providerRegisterOIDCTestOwner, r *providerRegisterOIDCTestRate) {
			r.err = identityhttp.ErrRateLimited
			r.retry = 2 * time.Second
		}, 429},
		{"quota unavailable", func(_ *providerRegisterOIDCTestOwner, r *providerRegisterOIDCTestRate) { r.err = errors.New("private") }, 503},
		{"forbidden", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) { o.err = sso.ErrForbidden }, 403},
		{"conflict", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) { o.err = sso.ErrConflict }, 409},
		{"unavailable", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) { o.err = errors.New("private") }, 503},
		{"unknown", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Completion.Outcome = identity.CommitOutcomeUnknown
		}, 503},
		{"organization", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Provider.OrganizationID = "other"
		}, 503},
		{"protocol", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Provider.Protocol = "oauth2"
		}, 503},
		{"enabled", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Provider.Enabled = true
		}, 503},
		{"version", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) { o.result.Provider.Version = 2 }, 503},
		{"verified domains", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Provider.VerifiedDomains = []string{"one.example"}
		}, 503},
		{"mapping", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Provider.MappingVersion = 3
		}, 503},
		{"requirements", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.VerificationRequirementCount = 1
		}, 503},
		{"tenant", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Completion.Binding.TenantID = "other"
		}, 503},
		{"user", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Completion.Binding.UserID = "other"
		}, 503},
		{"actor", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Completion.Binding.ActorID = "other"
		}, 503},
		{"record", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Completion.Binding.RecordID = "other"
		}, 503},
		{"operation", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Completion.Binding.OperationID = providerEnableOperation
		}, 503},
		{"before", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Completion.Feature.BeforeVersion = 1
		}, 503},
		{"receipt", func(o *providerRegisterOIDCTestOwner, _ *providerRegisterOIDCTestRate) {
			o.result.Completion.Feature = nil
		}, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, o, rate, request := providerRegisterOIDCFixture(t)
			tc.mutate(o, rate)
			h, _ := providerRegisterOIDCRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerRegisterOIDCBody))
			if w.Code != tc.status || strings.Contains(w.Body.String(), "configured-provider") || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
			if tc.status == 429 && (w.Header().Get("Retry-After") != "2" || o.calls != 0) {
				t.Fatal("lost quota denial")
			}
		})
	}
}

func TestProviderRegisterOIDCHTTPCurrentAuthorityAndCancellation(t *testing.T) {
	for _, phase := range []string{"before native", "after native", "canceled"} {
		t.Run(phase, func(t *testing.T) {
			c, o, rate, request := providerRegisterOIDCFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if phase == "before native" {
				now = now.Add(30 * time.Second)
			}
			o.after = func(call context.Context) {
				if _, ok := call.Deadline(); !ok {
					t.Fatal("unbounded native call")
				}
				if phase == "after native" {
					now = now.Add(30 * time.Second)
				}
				if phase == "canceled" {
					cancel()
				}
			}
			h, _ := providerRegisterOIDCRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerRegisterOIDCBody).WithContext(ctx))
			want := 503
			if phase == "before native" {
				want = 403
				if o.calls != 0 || rate.operation != "" {
					t.Fatal("expired authority entered native work")
				}
			}
			if w.Code != want || strings.Contains(w.Body.String(), "configured-provider") {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestProviderRegisterOIDCHTTPDomainsAndEndpointsMatchNativeBounds(t *testing.T) {
	for _, length := range []int{253, 254} {
		t.Run(fmt.Sprint("domain-bytes/", length), func(t *testing.T) {
			c, o, _, request := providerRegisterOIDCFixture(t)
			domain := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", length-192)
			domains, _ := json.Marshal([]string{domain})
			body := strings.Replace(providerRegisterOIDCBody, `["one.example","two.example"]`, string(domains), 1)
			o.result.VerificationRequirementCount = 1
			h, _ := providerRegisterOIDCRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(body))
			want := 200
			if length == 254 {
				want = 400
			}
			if w.Code != want {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
		})
	}
	for _, length := range []int{128, 129} {
		t.Run(fmt.Sprint("claim-bytes/", length), func(t *testing.T) {
			c, _, _, request := providerRegisterOIDCFixture(t)
			body := strings.Replace(providerRegisterOIDCBody, `"subjectClaim":"sub"`, `"subjectClaim":"`+strings.Repeat("s", length)+`"`, 1)
			h, _ := providerRegisterOIDCRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(body))
			want := 200
			if length == 129 {
				want = 400
			}
			if w.Code != want {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
		})
	}
	for _, count := range []int{1, 128, 129} {
		t.Run(fmt.Sprint("domains/", count), func(t *testing.T) {
			c, o, _, request := providerRegisterOIDCFixture(t)
			domains := make([]string, count)
			for i := range domains {
				domains[i] = fmt.Sprintf("domain-%d.example", i)
			}
			encoded, _ := json.Marshal(domains)
			body := strings.Replace(providerRegisterOIDCBody, `["one.example","two.example"]`, string(encoded), 1)
			o.result.VerificationRequirementCount = uint32(count)
			h, _ := providerRegisterOIDCRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(body))
			want := 200
			if count == 129 {
				want = 400
			}
			if w.Code != want {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
		})
	}
	for _, field := range []string{"issuer", "authorizationEndpoint", "tokenEndpoint", "jwksURI"} {
		maximum := 4096
		if field == "issuer" {
			maximum = 2048
		}
		for _, length := range []int{maximum, maximum + 1} {
			t.Run(fmt.Sprint(field, "/", length), func(t *testing.T) {
				c, _, _, request := providerRegisterOIDCFixture(t)
				var body map[string]any
				if json.Unmarshal([]byte(providerRegisterOIDCBody), &body) != nil {
					t.Fatal("body")
				}
				value := "https://idp.example/" + strings.Repeat("a", length-len("https://idp.example/"))
				body["staticMetadata"].(map[string]any)[field] = value
				if field == "issuer" {
					body["issuer"] = value
				}
				encoded, _ := json.Marshal(body)
				h, _ := providerRegisterOIDCRouter(t, c)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, request(string(encoded)))
				want := 200
				if length > maximum {
					want = 400
				}
				if w.Code != want {
					t.Fatalf("status=%d: %s", w.Code, w.Body.String())
				}
			})
		}
	}
}

func TestProviderRegisterOIDCHTTPOpaqueCustodyAndConfiguration(t *testing.T) {
	c, o, _, request := providerRegisterOIDCFixture(t)
	h, _ := providerRegisterOIDCRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(providerRegisterOIDCBody))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if _, err := json.Marshal(o.browser); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("serialized browser")
	}
	if _, err := json.Marshal(o.request); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("serialized request")
	}
	for _, mutate := range []func(*ProviderRegisterOIDCConfig){func(c *ProviderRegisterOIDCConfig) { c.Owner = nil }, func(c *ProviderRegisterOIDCConfig) { c.Owner = (*providerRegisterOIDCTestOwner)(nil) }, func(c *ProviderRegisterOIDCConfig) { c.AdminRate = nil }, func(c *ProviderRegisterOIDCConfig) { c.Sessions = nil }, func(c *ProviderRegisterOIDCConfig) { c.TrustedOrganizationID = "" }, func(c *ProviderRegisterOIDCConfig) { c.Now = nil }, func(c *ProviderRegisterOIDCConfig) { c.MaximumDuration = 6 * time.Second }} {
		copy := c
		mutate(&copy)
		if _, err := NewProviderRegisterOIDCFeature(copy); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("incomplete configuration selected", err)
		}
	}
}
