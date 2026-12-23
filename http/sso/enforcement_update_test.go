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

const enforcementRequiredBody = `{"organizationID":"configured-organization","expectedVersion":3,"mode":"required","providerID":"configured-provider","domain":"login.example.com"}`
const enforcementDisabledBody = `{"organizationID":"configured-organization","expectedVersion":3,"mode":"disabled","domain":"login.example.com"}`

// These doubles delimit transport proof. Real factor custody, lockout safety,
// organization authorization and durable key recovery belong to Reference.
type enforcementUpdateTestOwner struct {
	calls   int
	request EnforcementUpdateRequest
	browser EnforcementUpdateBrowser
	policy  sso.EnforcementPolicy
	receipt identity.CommandResult
	err     error
	after   func()
}

func (o *enforcementUpdateTestOwner) UpdateEnforcement(_ context.Context, b EnforcementUpdateBrowser, r EnforcementUpdateRequest) (sso.EnforcementPolicy, identity.CommandResult, error) {
	o.calls++
	o.browser, o.request = b, r
	if o.after != nil {
		o.after()
	}
	return o.policy, o.receipt, o.err
}

type enforcementUpdateTestRate struct {
	operation string
	user      identity.UserID
	err       error
	after     time.Duration
}

func (*enforcementUpdateTestRate) Configured() bool { return true }
func (a *enforcementUpdateTestRate) AdmitEnforcementUpdate(_ context.Context, _ identityhttp.NetworkFacts, operation string, user identity.UserID) (time.Duration, error) {
	a.operation, a.user = operation, user
	return a.after, a.err
}

func enforcementUpdateFixture(t *testing.T, mode string) (EnforcementUpdateConfig, *enforcementUpdateTestOwner, *enforcementUpdateTestRate, func(string) *http.Request) {
	t.Helper()
	c, directory, _, cookie, csrf := directoryHTTPFixture(t)
	c.Network.Limits.MaximumFields = 8
	receipt := directory.receipt(enforcementUpdateOperation, directory.completion, 3)
	receipt.Binding.RecordID = "configured-organization"
	parsed, _ := sso.ParseEnforcementMode(mode)
	policy, err := sso.NewEnforcementPolicy(sso.EnforcementPolicySpec{TenantID: testTenant, OrganizationID: "configured-organization", Version: 4, Mode: parsed})
	if err != nil {
		t.Fatal(err)
	}
	owner := &enforcementUpdateTestOwner{policy: policy, receipt: receipt}
	rate := &enforcementUpdateTestRate{}
	config := EnforcementUpdateConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: c.Cookie, Sessions: c.Sessions, AdminRate: rate, Owner: owner, Now: c.Now, MaximumDuration: c.MaximumDuration}
	request := func(body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/v1/sso/enforcement/update", strings.NewReader(body))
		r.Host, r.TLS, r.RemoteAddr = "tenant.example", &tls.ConnectionState{}, "192.0.2.17:32100"
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: cookie})
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://tenant.example")
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Idempotency-Key", "original-enforcement-update")
		return r
	}
	return config, owner, rate, request
}

func enforcementUpdateRouter(t *testing.T, c EnforcementUpdateConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	f, err := NewEnforcementUpdateFeature(c)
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

func TestEnforcementUpdateHTTPExactProfilesCustodyAndSafeResult(t *testing.T) {
	for _, tc := range []struct{ mode, body string }{{"required", enforcementRequiredBody}, {"disabled", enforcementDisabledBody}} {
		t.Run(tc.mode, func(t *testing.T) {
			c, owner, rate, request := enforcementUpdateFixture(t, tc.mode)
			h, _ := enforcementUpdateRouter(t, c)
			var original string
			for range 2 {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, request(tc.body))
				if w.Code != 200 {
					t.Fatalf("got %d: %s", w.Code, w.Body.String())
				}
				if original != "" && original != w.Body.String() {
					t.Fatal("original-key repeat changed safe response")
				}
				original = w.Body.String()
				var result map[string]json.RawMessage
				if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result) != 4 || string(result["organizationID"]) != `"configured-organization"` || string(result["version"]) != "4" || string(result["mode"]) != `"`+tc.mode+`"` {
					t.Fatalf("unsafe result: %s", original)
				}
				if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || strings.Contains(original, "login.example.com") || strings.Contains(original, "directory-owner") {
					t.Fatal("disclosed native authority or issued credentials")
				}
			}
			key, _ := identity.NewIdempotencyKey([]byte("original-enforcement-update"))
			want, _ := key.Digest([32]byte{1})
			got, _ := owner.request.Key.Digest([32]byte{1})
			if want != got || owner.request.OrganizationID != "configured-organization" || owner.request.ExpectedVersion != 3 || owner.request.Mode.Name() != tc.mode || owner.browser.Cookie.Token() == "" || owner.browser.CSRF == (session.CSRFToken{}) || owner.browser.TenantID != testTenant || owner.browser.Network.String() != "192.0.2.17" || rate.operation != enforcementUpdateOperation || rate.user != "directory-owner" {
				t.Fatal("lost exact request, original browser custody or current quota identity")
			}
			if tc.mode == "required" && (owner.request.ProviderID != "configured-provider" || owner.request.Domain != "login.example.com") {
				t.Fatal("activation lost explicit verified-route selection")
			}
			if tc.mode == "disabled" && (owner.request.ProviderID != "" || owner.request.Domain != "login.example.com") {
				t.Fatal("deactivation invented a provider or lost its recorded domain")
			}
		})
	}
}

func TestEnforcementUpdateHTTPRejectsBeforeNativeWork(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		mutate     func(*http.Request)
		status     int
	}{
		{"missing key", "", func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		{"duplicate key", "", func(r *http.Request) { r.Header.Add("Idempotency-Key", "other") }, 400},
		{"bearer", "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") }, 400},
		{"cookie", "", func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"duplicate cookie", "", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "other"}) }, 403},
		{"origin", "", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403},
		{"missing origin", "", func(r *http.Request) { r.Header.Del("Origin"); r.Header.Set("Referer", "https://tenant.example/") }, 403},
		{"csrf", "", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"tenant", "", func(r *http.Request) { r.Host = "other.example" }, 403},
		{"query", "", func(r *http.Request) { r.URL.RawQuery = "mode=disabled" }, 400},
		{"trailer", "", func(r *http.Request) { r.Trailer = http.Header{"Mode": {"disabled"}} }, 400},
		{"missing mode", `{"organizationID":"configured-organization","expectedVersion":3}`, nil, 400},
		{"unsupported mode", strings.Replace(enforcementRequiredBody, `"required"`, `"optional"`, 1), nil, 400},
		{"case mode", strings.Replace(enforcementRequiredBody, `"required"`, `"Required"`, 1), nil, 400},
		{"null mode", strings.Replace(enforcementRequiredBody, `"required"`, `null`, 1), nil, 400},
		{"missing provider", strings.Replace(enforcementRequiredBody, `,"providerID":"configured-provider"`, ``, 1), nil, 400},
		{"missing domain", strings.Replace(enforcementRequiredBody, `,"domain":"login.example.com"`, ``, 1), nil, 400},
		{"noncanonical domain", strings.Replace(enforcementRequiredBody, `login.example.com`, `Login.example.com`, 1), nil, 400},
		{"disabled route", strings.Replace(enforcementRequiredBody, `"required"`, `"disabled"`, 1), nil, 400},
		{"disabled without domain", strings.Replace(enforcementDisabledBody, `,"domain":"login.example.com"`, ``, 1), nil, 400},
		{"disabled noncanonical domain", strings.Replace(enforcementDisabledBody, `login.example.com`, `Login.example.com`, 1), nil, 400},
		{"caller recovery", strings.Replace(enforcementRequiredBody, `"expectedVersion":3`, `"expectedVersion":3,"recoveryExclusions":["other"]`, 1), nil, 400},
		{"caller command", strings.Replace(enforcementRequiredBody, `"expectedVersion":3`, `"expectedVersion":3,"commandID":"other"`, 1), nil, 400},
		{"version zero", strings.Replace(enforcementRequiredBody, `"expectedVersion":3`, `"expectedVersion":0`, 1), nil, 400},
		{"version overflow", strings.Replace(enforcementRequiredBody, `"expectedVersion":3`, `"expectedVersion":18446744073709551615`, 1), nil, 400},
		{"null organization", strings.Replace(enforcementRequiredBody, `"organizationID":"configured-organization"`, `"organizationID":null`, 1), nil, 400},
		{"case alias", strings.Replace(enforcementRequiredBody, `"organizationID"`, `"OrganizationID"`, 1), nil, 400},
		{"duplicate", strings.Replace(enforcementRequiredBody, `"expectedVersion":3`, `"expectedVersion":3,"expectedVersion":4`, 1), nil, 400},
		{"oversized", strings.Repeat(" ", 65536) + enforcementRequiredBody, nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, rate, request := enforcementUpdateFixture(t, "required")
			h, _ := enforcementUpdateRouter(t, c)
			body := tc.body
			if body == "" {
				body = enforcementRequiredBody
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

func TestEnforcementUpdateHTTPRateOwnerAndProjectionFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*enforcementUpdateTestOwner, *enforcementUpdateTestRate)
		status int
		calls  int
	}{
		{"quota", func(_ *enforcementUpdateTestOwner, r *enforcementUpdateTestRate) {
			r.err, r.after = identityhttp.ErrRateLimited, 2*time.Second
		}, 429, 0},
		{"quota unavailable", func(_ *enforcementUpdateTestOwner, r *enforcementUpdateTestRate) { r.err = errors.New("private") }, 503, 0},
		{"native forbidden", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) { o.err = sso.ErrForbidden }, 403, 1},
		{"native conflict", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) { o.err = sso.ErrConflict }, 409, 1},
		{"native unavailable", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) { o.err = errors.New("private") }, 503, 1},
		{"unknown", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.receipt.Outcome = identity.CommitOutcomeUnknown
		}, 503, 1},
		{"foreign tenant", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.receipt.Binding.TenantID = "other"
		}, 503, 1},
		{"foreign user", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) { o.receipt.Binding.UserID = "other" }, 503, 1},
		{"foreign record", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.receipt.Binding.RecordID = "other"
		}, 503, 1},
		{"foreign operation", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.receipt.Binding.OperationID = directoryStart
		}, 503, 1},
		{"foreign actor", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) { o.receipt.Binding.ActorID = "other" }, 503, 1},
		{"before version", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) { o.receipt.Feature.BeforeVersion = 2 }, 503, 1},
		{"after version", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) { o.receipt.Feature.AfterVersion = 5 }, 503, 1},
		{"empty policy", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) { o.policy = sso.EnforcementPolicy{} }, 503, 1},
		{"wrong policy mode", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			p, _ := o.policy.Spec()
			p.Mode, _ = sso.ParseEnforcementMode("disabled")
			o.policy, _ = sso.NewEnforcementPolicy(p)
		}, 503, 1},
		{"wrong policy organization", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			p, _ := o.policy.Spec()
			p.OrganizationID = "other"
			o.policy, _ = sso.NewEnforcementPolicy(p)
		}, 503, 1},
		{"wrong policy version", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			p, _ := o.policy.Spec()
			p.Version = 9
			o.policy, _ = sso.NewEnforcementPolicy(p)
		}, 503, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, rate, request := enforcementUpdateFixture(t, "required")
			tc.mutate(owner, rate)
			h, _ := enforcementUpdateRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(enforcementRequiredBody))
			if w.Code != tc.status || owner.calls != tc.calls || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "configured-organization") {
				t.Fatalf("status=%d calls=%d: %s", w.Code, owner.calls, w.Body.String())
			}
			if tc.status == 429 && w.Header().Get("Retry-After") != "2" {
				t.Fatal("missing administrative retry duration")
			}
		})
	}
}

func TestEnforcementUpdateHTTPAuthorityExpiryAndCancellation(t *testing.T) {
	for _, name := range []string{"expired observation", "expired csrf", "canceled", "expired after owner"} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, request := enforcementUpdateFixture(t, "required")
			now := c.Now()
			r := request(enforcementRequiredBody)
			switch name {
			case "expired observation":
				c.Now = func() time.Time { return now.Add(time.Minute) }
			case "expired csrf":
				c.Now = func() time.Time { return now.Add(25 * time.Hour) }
			case "canceled":
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
			case "expired after owner":
				c.Now = func() time.Time { return now }
				owner.after = func() { now = now.Add(time.Minute) }
			}
			h, _ := enforcementUpdateRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == 200 || strings.Contains(w.Body.String(), "configured-organization") {
				t.Fatal("expired or canceled authority disclosed success")
			}
			if name != "expired after owner" && owner.calls != 0 {
				t.Fatal("expired or canceled authority reached native mutation")
			}
		})
	}
}

func TestEnforcementUpdateHTTPConfigurationAndCustodyRedaction(t *testing.T) {
	c, _, _, _ := enforcementUpdateFixture(t, "required")
	for _, mutate := range []func(*EnforcementUpdateConfig){
		func(c *EnforcementUpdateConfig) { c.Owner = nil },
		func(c *EnforcementUpdateConfig) { var owner *enforcementUpdateTestOwner; c.Owner = owner },
		func(c *EnforcementUpdateConfig) { c.AdminRate = nil },
		func(c *EnforcementUpdateConfig) { c.Sessions = nil },
		func(c *EnforcementUpdateConfig) { c.Now = nil },
		func(c *EnforcementUpdateConfig) { c.TrustedOrigins = nil },
		func(c *EnforcementUpdateConfig) { c.MaximumDuration = 0 },
	} {
		copy := c
		mutate(&copy)
		if _, err := NewEnforcementUpdateFeature(copy); err == nil {
			t.Fatal("accepted missing required authority")
		}
	}
	browser := EnforcementUpdateBrowser{TenantID: "private-tenant"}
	if _, err := json.Marshal(browser); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("browser custody serialized")
	}
	if strings.Contains(fmt.Sprintf("%+v", browser), "private-tenant") {
		t.Fatal("browser custody leaked")
	}
}
