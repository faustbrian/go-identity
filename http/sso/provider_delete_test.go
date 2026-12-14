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
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const providerDeleteBody = `{"providerID":"configured-provider","expectedVersion":3}`
const providerDeleteCascade = "AQIDBAUGBwgJCgsMDQ4PEA"

type providerDeleteTestOwner struct {
	calls   int
	browser ProviderDeleteBrowser
	request sso.ProviderDeleteRequest
	result  sso.ProviderDeleteResult
	err     error
	after   func(context.Context)
}

func (o *providerDeleteTestOwner) DeleteProvider(ctx context.Context, b ProviderDeleteBrowser, r sso.ProviderDeleteRequest) (sso.ProviderDeleteResult, error) {
	o.calls++
	o.browser, o.request = b, r
	if o.after != nil {
		o.after(ctx)
	}
	return o.result, o.err
}

type providerDeleteTestRate struct {
	calls     int
	operation string
	user      identity.UserID
	err       error
}

func (*providerDeleteTestRate) Configured() bool { return true }
func (r *providerDeleteTestRate) AdmitProviderDelete(_ context.Context, _ identityhttp.NetworkFacts, operation string, user identity.UserID) (time.Duration, error) {
	r.calls++
	r.operation, r.user = operation, user
	return time.Second, r.err
}

// Transport proof stops at native deletion admission. Actual local denial,
// nine-consumer manifest and retained-generation recovery are native witnesses.
func providerDeleteFixture(t *testing.T) (ProviderDeleteConfig, *providerDeleteTestOwner, *providerDeleteTestRate, func(string) *http.Request) {
	t.Helper()
	c, _, _, request := providerDisableFixture(t)
	id, err := organization.ParseCascadeID(providerDeleteCascade)
	if err != nil {
		t.Fatal(err)
	}
	owner := &providerDeleteTestOwner{result: sso.ProviderDeleteResult{Cascade: organization.LifecycleCascadeResult{CascadeID: id, Generation: 1, Status: organization.CascadeDeletionPending}}}
	rate := &providerDeleteTestRate{}
	config := ProviderDeleteConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: c.Cookie, Sessions: c.Sessions, AdminRate: rate, Owner: owner, Now: c.Now, MaximumDuration: c.MaximumDuration}
	return config, owner, rate, func(body string) *http.Request {
		r := request(body)
		r.URL.Path = providerDeletePath
		r.RequestURI = providerDeletePath
		return r
	}
}

func providerDeleteRouter(t *testing.T, c ProviderDeleteConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	f, err := NewProviderDeleteFeature(c)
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

func TestProviderDeleteHTTPOriginalRepeatAndPendingCascade(t *testing.T) {
	c, o, rate, request := providerDeleteFixture(t)
	h, _ := providerDeleteRouter(t, c)
	want := `{"cascade":{"cascadeID":"` + providerDeleteCascade + `","generation":1,"status":"deletion-pending","externalLimitations":[]}}`
	for range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(providerDeleteBody))
		if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
			t.Fatalf("status=%d: %s", w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("unsafe pending response headers")
		}
	}
	if o.calls != 2 || o.request.ProviderID != "configured-provider" || o.request.ExpectedVersion != 3 || o.browser.TenantID != testTenant || o.browser.Network.String() != "192.0.2.17" || o.browser.Cookie.Token() == "" || o.browser.CSRF == (session.CSRFToken{}) || rate.operation != providerDeleteOperation || rate.user != "directory-owner" {
		t.Fatal("lost original provider version, browser custody or current admin identity")
	}
}

func TestProviderDeleteHTTPRejectsUnsupportedInputBeforeOwner(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		mutate     func(*http.Request)
		status     int
	}{
		{"header key", "", func(r *http.Request) { r.Header.Set("Idempotency-Key", "forbidden") }, 400},
		{"bearer", "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer forbidden") }, 400},
		{"no cookie", "", func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"no csrf", "", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"foreign origin", "", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403},
		{"no origin", "", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"foreign host", "", func(r *http.Request) { r.Host = "other.example" }, 403},
		{"query", "", func(r *http.Request) { r.URL.RawQuery = "providerID=other" }, 400},
		{"zero version", `{"providerID":"configured-provider","expectedVersion":0}`, nil, 400},
		{"max version", `{"providerID":"configured-provider","expectedVersion":18446744073709551615}`, nil, 400},
		{"version string", `{"providerID":"configured-provider","expectedVersion":"3"}`, nil, 400},
		{"null provider", `{"providerID":null,"expectedVersion":3}`, nil, 400},
		{"missing version", `{"providerID":"configured-provider"}`, nil, 400},
		{"command", `{"providerID":"configured-provider","expectedVersion":3,"commandID":"forbidden"}`, nil, 400},
		{"body key", `{"providerID":"configured-provider","expectedVersion":3,"idempotencyKey":"forbidden"}`, nil, 400},
		{"recovery command", `{"providerID":"configured-provider","expectedVersion":3,"failedCommandID":"forbidden"}`, nil, 400},
		{"organization", `{"providerID":"configured-provider","expectedVersion":3,"organizationID":"other"}`, nil, 400},
		{"duplicate", `{"providerID":"configured-provider","expectedVersion":3,"expectedVersion":3}`, nil, 400},
		{"case alias", `{"providerId":"configured-provider","expectedVersion":3}`, nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, o, rate, request := providerDeleteFixture(t)
			h, _ := providerDeleteRouter(t, c)
			body := tc.body
			if body == "" {
				body = providerDeleteBody
			}
			r := request(body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || o.calls != 0 || rate.calls != 0 {
				t.Fatalf("status=%d owner=%d rate=%d", w.Code, o.calls, rate.calls)
			}
		})
	}
}

func TestProviderDeleteHTTPContainsAmbiguityAndNeverInfersCleanup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*providerDeleteTestOwner, *providerDeleteTestRate)
		status int
	}{
		{"denied", func(o *providerDeleteTestOwner, _ *providerDeleteTestRate) { o.err = sso.ErrForbidden }, 403},
		{"conflict", func(o *providerDeleteTestOwner, _ *providerDeleteTestRate) { o.err = sso.ErrConflict }, 409},
		{"unknown", func(o *providerDeleteTestOwner, _ *providerDeleteTestRate) {
			o.err = errors.New("private unknown command")
		}, 503},
		{"rate", func(_ *providerDeleteTestOwner, r *providerDeleteTestRate) { r.err = identityhttp.ErrRateLimited }, 429},
		{"rate unavailable", func(_ *providerDeleteTestOwner, r *providerDeleteTestRate) { r.err = errors.New("private rate") }, 503},
		{"zero cascade", func(o *providerDeleteTestOwner, _ *providerDeleteTestRate) { o.result = sso.ProviderDeleteResult{} }, 503},
		{"noncanonical cascade", func(o *providerDeleteTestOwner, _ *providerDeleteTestRate) { o.result.Cascade.CascadeID = "invalid" }, 503},
		{"wrong generation", func(o *providerDeleteTestOwner, _ *providerDeleteTestRate) { o.result.Cascade.Generation = 2 }, 503},
		{"unknown cascade", func(o *providerDeleteTestOwner, _ *providerDeleteTestRate) {
			o.result.Cascade.Status = organization.CascadeUnknown
		}, 503},
		{"terminal cascade", func(o *providerDeleteTestOwner, _ *providerDeleteTestRate) {
			o.result.Cascade.Status = organization.CascadeDeleted
		}, 503},
		{"active cascade", func(o *providerDeleteTestOwner, _ *providerDeleteTestRate) {
			o.result.Cascade.Status = organization.CascadeActive
		}, 503},
		{"limitations", func(o *providerDeleteTestOwner, _ *providerDeleteTestRate) {
			o.result.Cascade.ExternalLimitations = []organization.CascadeExternalLimitation{{ConsumerID: "private-target", Code: organization.CascadeExternalOutcomeUnknown}}
		}, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, o, rate, request := providerDeleteFixture(t)
			tc.mutate(o, rate)
			h, _ := providerDeleteRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerDeleteBody))
			if w.Code != tc.status || strings.Contains(w.Body.String(), providerDeleteCascade) || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("status=%d: %s", w.Code, w.Body.String())
			}
			if rate.err != nil && o.calls != 0 {
				t.Fatal("rate failure reached owner")
			}
			if tc.status == 429 && w.Header().Get("Retry-After") != "1" {
				t.Fatal("missing bounded retry delay")
			}
		})
	}
}

func TestProviderDeleteBrowserAndConstructionPreserveCustody(t *testing.T) {
	for _, mutate := range []func(*ProviderDeleteConfig){func(c *ProviderDeleteConfig) { c.Owner = nil }, func(c *ProviderDeleteConfig) { c.AdminRate = (*providerDeleteTestRate)(nil) }, func(c *ProviderDeleteConfig) { c.Sessions = nil }, func(c *ProviderDeleteConfig) { c.Now = nil }, func(c *ProviderDeleteConfig) { c.MaximumDuration = 0 }} {
		c, o, rate, _ := providerDeleteFixture(t)
		mutate(&c)
		if _, err := NewProviderDeleteFeature(c); !errors.Is(err, identityhttp.ErrInvalidInput) || o.calls != 0 || rate.calls != 0 {
			t.Fatal("invalid construction accepted or did work")
		}
	}
	if _, err := json.Marshal(ProviderDeleteBrowser{}); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("serialized browser custody")
	}
	if fmt.Sprintf("%#v", ProviderDeleteBrowser{}) != "ssohttp.ProviderDeleteBrowser(redacted)" {
		t.Fatal("formatted browser custody")
	}
}

func TestProviderDeleteHTTPBoundsOwnerAndSuppressesExpiredDisclosure(t *testing.T) {
	c, o, _, request := providerDeleteFixture(t)
	at := c.Now()
	c.Now = func() time.Time { return at }
	o.after = func(ctx context.Context) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > c.MaximumDuration {
			t.Error("native owner did not receive bounded request context")
		}
		at = at.Add(48 * time.Hour)
	}
	h, _ := providerDeleteRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(providerDeleteBody))
	if w.Code != 503 || o.calls != 1 || strings.Contains(w.Body.String(), providerDeleteCascade) {
		t.Fatal("expired primary authority disclosed pending cascade")
	}

	c, o, _, request = providerDeleteFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	o.after = func(context.Context) { cancel() }
	h, _ = providerDeleteRouter(t, c)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request(providerDeleteBody).WithContext(ctx))
	if w.Code != 503 || strings.Contains(w.Body.String(), providerDeleteCascade) {
		t.Fatal("canceled operation disclosed cascade")
	}

	c, o, rate, request := providerDeleteFixture(t)
	h, _ = providerDeleteRouter(t, c)
	cancel()
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request(providerDeleteBody).WithContext(ctx))
	if w.Code != 503 || o.calls != 0 || rate.calls != 0 {
		t.Fatal("already canceled operation reached protected work")
	}
}
