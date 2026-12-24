package ssohttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

const enforcementTestFactor = "AQIDBAUGBwgJCgsMDQ4PEA"
const enforcementTestExclusion = `{"userID":"directory-owner","policyVersion":4,"factorID":"` + enforcementTestFactor + `","enrollmentVersion":2,"factorAuthorityVersion":5}`
const enforcementRequiredBody = `{"organizationID":"configured-organization","expectedVersion":3,"mode":"required","verifiedDomains":["second.example.com","login.example.com"],"recoveryExclusions":[` + enforcementTestExclusion + `]}`
const enforcementDisabledBody = `{"organizationID":"configured-organization","expectedVersion":3,"mode":"disabled","verifiedDomains":["second.example.com","login.example.com"],"recoveryExclusions":[]}`

// These doubles delimit transport proof. Real factor custody, lockout safety,
// organization authorization and durable key recovery belong to Reference.
type enforcementUpdateTestOwner struct {
	calls   int
	request EnforcementUpdateRequest
	browser EnforcementUpdateBrowser
	result  sso.EnforcementUpdateResult
	err     error
	after   func()
}

func (o *enforcementUpdateTestOwner) UpdateEnforcement(_ context.Context, b EnforcementUpdateBrowser, r EnforcementUpdateRequest) (sso.EnforcementUpdateResult, error) {
	o.calls++
	o.browser, o.request = b, r
	if o.after != nil {
		o.after()
	}
	return o.result, o.err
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
	c.Network.Limits.MaximumFields = 32
	receipt := directory.receipt(enforcementUpdateOperation, directory.completion, 3)
	receipt.Binding.RecordID = "configured-organization"
	owner := &enforcementUpdateTestOwner{result: sso.EnforcementUpdateResult{PolicyVersion: 4, Mode: mode,
		VerifiedDomains: []string{"login.example.com", "second.example.com"}, Completion: receipt}}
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
				if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result) != 4 || string(result["policyVersion"]) != "4" || string(result["mode"]) != `"`+tc.mode+`"` ||
					string(result["verifiedDomains"]) != `["login.example.com","second.example.com"]` || len(result["completion"]) == 0 {
					t.Fatalf("unsafe result: %s", original)
				}
				if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || strings.Contains(original, "directory-owner") || strings.Contains(original, enforcementTestFactor) {
					t.Fatal("disclosed native authority or issued credentials")
				}
			}
			key, _ := identity.NewIdempotencyKey([]byte("original-enforcement-update"))
			want, _ := key.Digest([32]byte{1})
			got, _ := owner.request.Key.Digest([32]byte{1})
			if want != got || owner.request.OrganizationID != "configured-organization" || owner.request.ExpectedVersion != 3 || owner.request.Mode.Name() != tc.mode || owner.browser.Cookie.Token() == "" || owner.browser.CSRF == (session.CSRFToken{}) || owner.browser.TenantID != testTenant || owner.browser.Network.String() != "192.0.2.17" || rate.operation != enforcementUpdateOperation || rate.user != "directory-owner" {
				t.Fatal("lost exact request, original browser custody or current quota identity")
			}
			if !reflect.DeepEqual(owner.request.VerifiedDomains, []string{"second.example.com", "login.example.com"}) {
				t.Fatal("lost the declared domain set or its exact order", owner.request.VerifiedDomains)
			}
			if tc.mode == "disabled" && len(owner.request.RecoveryExclusions) != 0 {
				t.Fatal("deactivation invented a recovery exclusion")
			}
			if tc.mode == "required" {
				if len(owner.request.RecoveryExclusions) != 1 {
					t.Fatal("activation lost its declared recovery exclusion")
				}
				spec, err := owner.request.RecoveryExclusions[0].Spec()
				if err != nil || spec.TenantID != testTenant || spec.OrganizationID != "configured-organization" || spec.UserID != "directory-owner" ||
					spec.PolicyVersion != 4 || string(spec.FactorID) != enforcementTestFactor || spec.EnrollmentVersion != 2 || spec.FactorAuthorityVersion != 5 {
					t.Fatal("declared recovery exclusion was not bound to the trusted tenant and organization", err)
				}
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
		{"missing domains", strings.Replace(enforcementRequiredBody, `"verifiedDomains":["second.example.com","login.example.com"],`, ``, 1), nil, 400},
		{"empty domains", strings.Replace(enforcementRequiredBody, `["second.example.com","login.example.com"]`, `[]`, 1), nil, 400},
		{"null domains", strings.Replace(enforcementRequiredBody, `["second.example.com","login.example.com"]`, `null`, 1), nil, 400},
		{"duplicate domain", strings.Replace(enforcementRequiredBody, `"login.example.com"]`, `"second.example.com"]`, 1), nil, 400},
		{"noncanonical domain", strings.Replace(enforcementRequiredBody, `login.example.com`, `Login.example.com`, 1), nil, 400},
		{"trailing-dot domain", strings.Replace(enforcementRequiredBody, `login.example.com`, `login.example.com.`, 1), nil, 400},
		{"too many domains", strings.Replace(enforcementRequiredBody, `["second.example.com","login.example.com"]`, enforcementTestDomains(129), 1), nil, 400},
		{"missing exclusions", strings.Replace(enforcementRequiredBody, `,"recoveryExclusions":[`+enforcementTestExclusion+`]`, ``, 1), nil, 400},
		{"null exclusions", strings.Replace(enforcementRequiredBody, `[`+enforcementTestExclusion+`]`, `null`, 1), nil, 400},
		{"too many exclusions", strings.Replace(enforcementRequiredBody, `[`+enforcementTestExclusion+`]`, `[`+strings.Repeat(enforcementTestExclusion+`,`, 32)+enforcementTestExclusion+`]`, 1), nil, 400},
		{"exclusion factor", strings.Replace(enforcementRequiredBody, enforcementTestFactor, `short`, 1), nil, 400},
		{"exclusion zero version", strings.Replace(enforcementRequiredBody, `"enrollmentVersion":2`, `"enrollmentVersion":0`, 1), nil, 400},
		{"exclusion tenant", strings.Replace(enforcementRequiredBody, `"userID":"directory-owner",`, `"userID":"directory-owner","tenantID":"other",`, 1), nil, 400},
		{"exclusion missing user", strings.Replace(enforcementRequiredBody, `"userID":"directory-owner",`, ``, 1), nil, 400},
		{"native provider body", `{"organizationID":"configured-organization","expectedVersion":3,"mode":"required","providerID":"configured-provider","domain":"login.example.com"}`, nil, 400},
		{"provider field", strings.Replace(enforcementRequiredBody, `"expectedVersion":3`, `"expectedVersion":3,"providerID":"configured-provider"`, 1), nil, 400},
		{"required at final revision", strings.Replace(enforcementRequiredBody, `"expectedVersion":3`, `"expectedVersion":18446744073709551614`, 1), nil, 400},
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
			c.Network.Limits.MaximumFields = 400
			c.Network.Limits.MaximumBodyBytes, c.Network.Limits.MaximumDecodedBytes = 65536, 65536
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
			o.result.Completion.Outcome = identity.CommitOutcomeUnknown
		}, 503, 1},
		{"unknown variant", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.result, o.err = sso.EnforcementUpdateResult{Completion: o.result.Completion}, sso.EnforcementUpdateUnknownCompletionError{}
		}, 503, 1},
		{"replay variant", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.result, o.err = sso.EnforcementUpdateResult{}, sso.ConflictError{}
		}, 409, 1},
		{"foreign tenant", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.result.Completion.Binding.TenantID = "other"
		}, 503, 1},
		{"foreign user", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.result.Completion.Binding.UserID = "other"
		}, 503, 1},
		{"foreign record", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.result.Completion.Binding.RecordID = "other"
		}, 503, 1},
		{"foreign operation", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.result.Completion.Binding.OperationID = directoryStart
		}, 503, 1},
		{"foreign actor", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.result.Completion.Binding.ActorID = "other"
		}, 503, 1},
		{"before version", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.result.Completion.Feature.BeforeVersion = 2
		}, 503, 1},
		{"after version", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.result.Completion.Feature.AfterVersion = 5
		}, 503, 1},
		{"empty result", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.result = sso.EnforcementUpdateResult{}
		}, 503, 1},
		{"wrong result mode", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) { o.result.Mode = "disabled" }, 503, 1},
		{"wrong result version", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) { o.result.PolicyVersion = 9 }, 503, 1},
		{"wrong result domains", func(o *enforcementUpdateTestOwner, _ *enforcementUpdateTestRate) {
			o.result.VerifiedDomains = []string{"login.example.com"}
		}, 503, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, rate, request := enforcementUpdateFixture(t, "required")
			tc.mutate(owner, rate)
			h, _ := enforcementUpdateRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(enforcementRequiredBody))
			if w.Code != tc.status || owner.calls != tc.calls || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "example.com") {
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
			if w.Code == 200 || strings.Contains(w.Body.String(), "example.com") {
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

func enforcementTestDomains(n int) string {
	domains := make([]string, n)
	for i := range domains {
		domains[i] = fmt.Sprintf(`"d%03d.example.com"`, i)
	}
	return "[" + strings.Join(domains, ",") + "]"
}

// The full v1 bounds pass the transport under deployment limits sized for
// them: 128 canonical domains and 32 exclusions reach the owner intact.
func TestEnforcementUpdateHTTPAcceptsTheV1Bounds(t *testing.T) {
	c, owner, _, request := enforcementUpdateFixture(t, "required")
	c.Network.Limits.MaximumFields = 400
	c.Network.Limits.MaximumBodyBytes, c.Network.Limits.MaximumDecodedBytes = 65536, 65536
	body := strings.Replace(enforcementRequiredBody, `["second.example.com","login.example.com"]`, enforcementTestDomains(128), 1)
	body = strings.Replace(body, `[`+enforcementTestExclusion+`]`, `[`+strings.Repeat(enforcementTestExclusion+`,`, 31)+enforcementTestExclusion+`]`, 1)
	h, _ := enforcementUpdateRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(body))
	if owner.calls != 1 || len(owner.request.VerifiedDomains) != 128 || len(owner.request.RecoveryExclusions) != 32 {
		t.Fatalf("the v1 bounds did not reach the owner: status=%d calls=%d", w.Code, owner.calls)
	}
}

// The largest v1 request passes the real shared decoder at exactly the
// minimum limits Reference requires (325 fields, depth 3, 48 KiB): 128
// 253-byte domains and 32 exclusions with 128-byte user IDs reach the owner.
func TestEnforcementUpdateHTTPAcceptsTheLargestRequestAtTheMinimumLimits(t *testing.T) {
	c, owner, _, request := enforcementUpdateFixture(t, "required")
	c.Network.Limits.MaximumFields, c.Network.Limits.MaximumDepth = 325, 3
	c.Network.Limits.MaximumBodyBytes, c.Network.Limits.MaximumDecodedBytes = 48<<10, 48<<10
	domains := make([]string, 128)
	for i := range domains {
		domains[i] = fmt.Sprintf("%03d", i) + strings.Repeat("a", 60) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 57) + ".com"
	}
	exclusions := make([]map[string]any, 32)
	for i := range exclusions {
		exclusions[i] = map[string]any{"userID": strings.Repeat("u", 127) + string(rune('a'+i%26)), "policyVersion": uint64(math.MaxUint64 - 1),
			"factorID": enforcementTestFactor, "enrollmentVersion": uint64(math.MaxUint64 - 1), "factorAuthorityVersion": uint64(math.MaxUint64 - 1)}
	}
	body, err := json.Marshal(map[string]any{"organizationID": "configured-organization", "expectedVersion": uint64(math.MaxUint64 - 2), "mode": "required",
		"verifiedDomains": domains, "recoveryExclusions": exclusions})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := enforcementUpdateRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(string(body)))
	if owner.calls != 1 || len(owner.request.VerifiedDomains) != 128 || len(owner.request.RecoveryExclusions) != 32 {
		t.Fatalf("the largest v1 request did not pass at the minimum limits: %d bytes, status=%d calls=%d %s", len(body), w.Code, owner.calls, w.Body.String())
	}
	c.Network.Limits.MaximumFields = 324
	h, _ = enforcementUpdateRouter(t, c)
	owner.calls = 0
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request(string(body)))
	if w.Code != 400 || owner.calls != 0 {
		t.Fatal("one field below the minimum still admitted the largest request", w.Code)
	}
}
