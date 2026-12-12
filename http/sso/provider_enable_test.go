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

const providerEnableBody = `{"providerID":"configured-provider","expectedVersion":3,"domain":"enable.example.com"}`

// Native readiness, durable preparation and commit recovery are covered by the
// composed owner witness; these doubles expose only the transport boundary.
type providerEnableTestOwner struct {
	calls   int
	browser ProviderEnableBrowser
	request ProviderEnableRequest
	result  sso.ProviderEnableResult
	err     error
	after   func(context.Context)
}

func (o *providerEnableTestOwner) EnableProvider(ctx context.Context, b ProviderEnableBrowser, r ProviderEnableRequest) (sso.ProviderEnableResult, error) {
	o.calls++
	o.browser, o.request = b, r
	if o.after != nil {
		o.after(ctx)
	}
	return o.result, o.err
}

type providerEnableTestRate struct {
	operation string
	user      identity.UserID
	err       error
	after     time.Duration
}

func (*providerEnableTestRate) Configured() bool { return true }
func (a *providerEnableTestRate) AdmitProviderEnable(_ context.Context, _ identityhttp.NetworkFacts, operation string, user identity.UserID) (time.Duration, error) {
	a.operation, a.user = operation, user
	return a.after, a.err
}

func providerEnableFixture(t *testing.T) (ProviderEnableConfig, *providerEnableTestOwner, *providerEnableTestRate, func(string) *http.Request) {
	t.Helper()
	c, original, _, request := providerUpdateFixture(t)
	owner := &providerEnableTestOwner{result: sso.ProviderEnableResult{Provider: sso.Provider{ID: "configured-provider", OrganizationID: "configured-organization", Protocol: "oidc", Version: 4, Enabled: true, VerifiedDomains: []string{"enable.example.com"}, MappingVersion: 2}, Completion: original.result.Completion}}
	owner.result.Completion.Binding.OperationID = providerEnableOperation
	owner.result.Completion.Binding.SchemaID = "sso-provider.enable-v1"
	owner.result.Completion.Feature.Operation.OperationID = providerEnableOperation
	owner.result.Completion.Feature.Operation.SchemaID = owner.result.Completion.Binding.SchemaID
	rate := &providerEnableTestRate{}
	config := ProviderEnableConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: c.Cookie, Sessions: c.Sessions, AdminRate: rate, Owner: owner, TrustedOrganizationID: "configured-organization", Now: c.Now, MaximumDuration: c.MaximumDuration}
	return config, owner, rate, func(body string) *http.Request {
		r := request(body)
		r.URL.Path = providerEnablePath
		r.RequestURI = providerEnablePath
		r.Header.Set("Idempotency-Key", "original-provider-enable")
		return r
	}
}

func providerEnableRouter(t *testing.T, c ProviderEnableConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	f, err := NewProviderEnableFeature(c)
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

func TestProviderEnableHTTPOriginalCustodyAndSafeResult(t *testing.T) {
	c, owner, rate, request := providerEnableFixture(t)
	h, _ := providerEnableRouter(t, c)
	var first string
	for range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(providerEnableBody))
		if w.Code != 200 {
			t.Fatalf("got %d: %s", w.Code, w.Body.String())
		}
		var result map[string]json.RawMessage
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result) != 4 || string(result["providerID"]) != `"configured-provider"` || string(result["version"]) != "4" || string(result["enabled"]) != "true" {
			t.Fatalf("unexpected result: %s", w.Body.String())
		}
		if first != "" && first != w.Body.String() {
			t.Fatal("repeat changed original projection")
		}
		first = w.Body.String()
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || strings.Contains(first, "configured-organization") || strings.Contains(first, "enable.example.com") {
			t.Fatal("unexpected disclosure")
		}
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-provider-enable"))
	want, _ := key.Digest([32]byte{1})
	got, _ := owner.request.Key.Digest([32]byte{1})
	if got != want || owner.request.ProviderID != "configured-provider" || owner.request.ExpectedVersion != 3 || owner.request.Domain != "enable.example.com" || owner.browser.Cookie.Token() == "" || owner.browser.CSRF == (session.CSRFToken{}) || owner.browser.TenantID != testTenant || owner.browser.Network.String() != "192.0.2.17" || rate.operation != providerEnableOperation || rate.user != "directory-owner" {
		t.Fatal("lost original request custody or current quota identity")
	}
}

func TestProviderEnableHTTPClosedRequest(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		mutate     func(*http.Request)
		status     int
	}{
		{"missing key", "", func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		{"duplicate key", "", func(r *http.Request) { r.Header.Add("Idempotency-Key", "other") }, 400},
		{"missing cookie", "", func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"missing csrf", "", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"missing origin", "", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"zero version", `{"providerID":"configured-provider","expectedVersion":0,"domain":"enable.example.com"}`, nil, 400},
		{"maximum version", `{"providerID":"configured-provider","expectedVersion":18446744073709551615,"domain":"enable.example.com"}`, nil, 400},
		{"noncanonical domain", `{"providerID":"configured-provider","expectedVersion":3,"domain":"Enable.Example.com"}`, nil, 400},
		{"missing domain", `{"providerID":"configured-provider","expectedVersion":3}`, nil, 400},
		{"null domain", `{"providerID":"configured-provider","expectedVersion":3,"domain":null}`, nil, 400},
		{"extra field", `{"providerID":"configured-provider","expectedVersion":3,"domain":"enable.example.com","organizationID":"configured-organization"}`, nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, o, rate, request := providerEnableFixture(t)
			h, _ := providerEnableRouter(t, c)
			body := tc.body
			if body == "" {
				body = providerEnableBody
			}
			r := request(body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || o.calls != 0 || rate.operation != "" {
				t.Fatalf("status=%d native=%d: %s", w.Code, o.calls, w.Body.String())
			}
		})
	}
}

func TestProviderEnableHTTPFailureSuppression(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*providerEnableTestOwner, *providerEnableTestRate)
		status int
	}{
		{"quota", func(_ *providerEnableTestOwner, r *providerEnableTestRate) {
			r.err = identityhttp.ErrRateLimited
			r.after = 2 * time.Second
		}, 429},
		{"quota unavailable", func(_ *providerEnableTestOwner, r *providerEnableTestRate) { r.err = errors.New("private") }, 503},
		{"forbidden", func(o *providerEnableTestOwner, _ *providerEnableTestRate) { o.err = sso.ErrForbidden }, 403},
		{"conflict", func(o *providerEnableTestOwner, _ *providerEnableTestRate) { o.err = sso.ErrConflict }, 409},
		{"unknown", func(o *providerEnableTestOwner, _ *providerEnableTestRate) {
			o.result.Completion.Outcome = identity.CommitOutcomeUnknown
		}, 503},
		{"wrong organization", func(o *providerEnableTestOwner, _ *providerEnableTestRate) {
			o.result.Provider.OrganizationID = "other"
		}, 503},
		{"wrong provider", func(o *providerEnableTestOwner, _ *providerEnableTestRate) { o.result.Provider.ID = "other" }, 503},
		{"wrong version", func(o *providerEnableTestOwner, _ *providerEnableTestRate) { o.result.Provider.Version = 5 }, 503},
		{"disabled", func(o *providerEnableTestOwner, _ *providerEnableTestRate) { o.result.Provider.Enabled = false }, 503},
		{"wrong protocol", func(o *providerEnableTestOwner, _ *providerEnableTestRate) { o.result.Provider.Protocol = "oauth2" }, 503},
		{"wrong domain", func(o *providerEnableTestOwner, _ *providerEnableTestRate) {
			o.result.Provider.VerifiedDomains = []string{"other.example.com"}
		}, 503},
		{"missing mapping", func(o *providerEnableTestOwner, _ *providerEnableTestRate) { o.result.Provider.MappingVersion = 0 }, 503},
		{"wrong user", func(o *providerEnableTestOwner, _ *providerEnableTestRate) {
			o.result.Completion.Binding.UserID = "other"
		}, 503},
		{"wrong operation", func(o *providerEnableTestOwner, _ *providerEnableTestRate) {
			o.result.Completion.Binding.OperationID = directoryStart
		}, 503},
		{"wrong tenant", func(o *providerEnableTestOwner, _ *providerEnableTestRate) {
			o.result.Completion.Binding.TenantID = "other"
		}, 503},
		{"wrong actor", func(o *providerEnableTestOwner, _ *providerEnableTestRate) {
			o.result.Completion.Binding.ActorID = "other"
		}, 503},
		{"wrong record", func(o *providerEnableTestOwner, _ *providerEnableTestRate) {
			o.result.Completion.Binding.RecordID = "other"
		}, 503},
		{"missing receipt", func(o *providerEnableTestOwner, _ *providerEnableTestRate) {
			o.result.Completion.Feature = nil
		}, 503},
		{"wrong before version", func(o *providerEnableTestOwner, _ *providerEnableTestRate) {
			o.result.Completion.Feature.BeforeVersion = 2
		}, 503},
		{"wrong after version", func(o *providerEnableTestOwner, _ *providerEnableTestRate) {
			o.result.Completion.Feature.AfterVersion = 5
		}, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, o, rate, request := providerEnableFixture(t)
			tc.mutate(o, rate)
			h, _ := providerEnableRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerEnableBody))
			if w.Code != tc.status || strings.Contains(w.Body.String(), "configured-provider") || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
			if tc.status == 429 && w.Header().Get("Retry-After") != "2" {
				t.Fatal("missing retry delay")
			}
		})
	}
}

func TestProviderEnableHTTPDoesNotInventEnforcementReadiness(t *testing.T) {
	c, o, _, request := providerEnableFixture(t)
	o.result.Provider.EnforcementVersion = 7
	o.result.Provider.VerifiedDomains = append(o.result.Provider.VerifiedDomains, "other.example.com")
	h, _ := providerEnableRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(providerEnableBody))
	if w.Code != 200 {
		t.Fatalf("got %d: %s", w.Code, w.Body.String())
	}
}

func TestProviderEnableBrowserRedactsCustody(t *testing.T) {
	c, o, _, request := providerEnableFixture(t)
	h, _ := providerEnableRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(providerEnableBody))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if _, err := json.Marshal(o.browser); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("serialized browser custody")
	}
	if fmt.Sprintf("%+v", o.browser) != "ssohttp.ProviderEnableBrowser(redacted)" {
		t.Fatal("formatted browser custody")
	}
}

func TestProviderEnableHTTPRechecksSessionAndCancellationBeforeOutput(t *testing.T) {
	for _, phase := range []string{"expired observation", "canceled request"} {
		t.Run(phase, func(t *testing.T) {
			c, owner, _, request := providerEnableFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			owner.after = func(call context.Context) {
				if _, ok := call.Deadline(); !ok {
					t.Fatal("native call is unbounded")
				}
				if phase == "expired observation" {
					now = now.Add(30 * time.Second)
				} else {
					cancel()
				}
			}
			h, _ := providerEnableRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerEnableBody).WithContext(ctx))
			if w.Code != 503 || strings.Contains(w.Body.String(), "configured-provider") {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestProviderEnableHTTPConfigurationIsExplicit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*ProviderEnableConfig)
	}{
		{"owner", func(c *ProviderEnableConfig) { c.Owner = nil }},
		{"typed nil owner", func(c *ProviderEnableConfig) { c.Owner = (*providerEnableTestOwner)(nil) }},
		{"rate", func(c *ProviderEnableConfig) { c.AdminRate = nil }},
		{"sessions", func(c *ProviderEnableConfig) { c.Sessions = nil }},
		{"organization", func(c *ProviderEnableConfig) { c.TrustedOrganizationID = "" }},
		{"clock", func(c *ProviderEnableConfig) { c.Now = nil }},
		{"duration", func(c *ProviderEnableConfig) { c.MaximumDuration = 6 * time.Second }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, _, _ := providerEnableFixture(t)
			tc.mutate(&c)
			if _, err := NewProviderEnableFeature(c); !errors.Is(err, identityhttp.ErrInvalidInput) || owner.calls != 0 {
				t.Fatal("incomplete configuration selected native work", err)
			}
		})
	}
}
