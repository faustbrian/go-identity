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

const providerDisableBody = `{"providerID":"configured-provider","expectedVersion":3,"reason":"Retire this provider","activeTransactionDisposition":"drain"}`

// Transport tests borrow the existing primary-session fixture; the native
// owner remains responsible for authorization, CSRF HMAC and durable effects.
type providerDisableTestOwner struct {
	calls   int
	browser ProviderDisableBrowser
	request sso.ProviderDisableRequest
	result  sso.ProviderDisableResult
	err     error
	after   func()
}

func (o *providerDisableTestOwner) DisableProvider(_ context.Context, b ProviderDisableBrowser, r sso.ProviderDisableRequest) (sso.ProviderDisableResult, error) {
	o.calls++
	o.browser, o.request = b, r
	if o.after != nil {
		o.after()
	}
	return o.result, o.err
}

type providerDisableTestRate struct {
	operation string
	user      identity.UserID
	err       error
	retry     time.Duration
}

func (*providerDisableTestRate) Configured() bool { return true }
func (a *providerDisableTestRate) AdmitProviderDisable(_ context.Context, _ identityhttp.NetworkFacts, operation string, user identity.UserID) (time.Duration, error) {
	a.operation, a.user = operation, user
	return a.retry, a.err
}

func providerDisableFixture(t *testing.T) (ProviderDisableConfig, *providerDisableTestOwner, *providerDisableTestRate, func(string) *http.Request) {
	t.Helper()
	c, directory, _, cookie, csrf := directoryHTTPFixture(t)
	c.Network.Limits.MaximumBodyBytes = 32768
	c.Network.Limits.MaximumDecodedBytes = 32768
	receipt := directory.receipt(providerDisableOperation, directory.completion, 3)
	receipt.Binding.RecordID = "configured-provider"
	owner := &providerDisableTestOwner{result: sso.ProviderDisableResult{Disabled: true, ActiveTransactionCount: 7, Completion: receipt}}
	rate := &providerDisableTestRate{}
	config := ProviderDisableConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: c.Cookie, Sessions: c.Sessions, AdminRate: rate, Owner: owner, Now: c.Now, MaximumDuration: c.MaximumDuration}
	return config, owner, rate, func(body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/v1/sso/provider/disable", strings.NewReader(body))
		r.Host, r.TLS, r.RemoteAddr = "tenant.example", &tls.ConnectionState{}, "192.0.2.17:32100"
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: cookie})
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://tenant.example")
		r.Header.Set("X-CSRF-Token", csrf)
		return r
	}
}

func providerDisableRouter(t *testing.T, c ProviderDisableConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	f, err := NewProviderDisableFeature(c)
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

func TestProviderDisableHTTPOriginalCustodyAndRepeat(t *testing.T) {
	for _, mode := range []string{"drain", "revoke"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, rate, request := providerDisableFixture(t)
			h, _ := providerDisableRouter(t, c)
			body := strings.Replace(providerDisableBody, `"drain"`, `"`+mode+`"`, 1)
			var original string
			for range 2 {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, request(body))
				if w.Code != 200 {
					t.Fatalf("got %d: %s", w.Code, w.Body.String())
				}
				if original != "" && original != w.Body.String() {
					t.Fatal("repeat changed original native receipt")
				}
				original = w.Body.String()
				var out map[string]json.RawMessage
				if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out) != 4 || string(out["disabled"]) != "true" || string(out["deleted"]) != "false" || string(out["activeTransactionCount"]) != "7" {
					t.Fatalf("unexpected result: %s", w.Body.String())
				}
				if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || strings.Contains(original, "Retire") || strings.Contains(original, "directory-owner") || strings.Contains(original, "configured-provider") {
					t.Fatal("disclosed native authority or reason")
				}
			}
			binding, err := owner.request.ActiveTransactionDisposition.Bindings()
			if err != nil || owner.request.Validate() != nil || owner.request.ProviderID != "configured-provider" || owner.request.ExpectedVersion != 3 || owner.request.Reason != "Retire this provider" || string(binding.ProviderID) != owner.request.ProviderID || binding.ProviderVersion != 3 || string(binding.Mode) != mode {
				t.Fatal("lost exact original request or disposition binding")
			}
			if owner.browser.Cookie.Token() == "" || owner.browser.CSRF == (session.CSRFToken{}) || owner.browser.TenantID != testTenant || owner.browser.Network.String() != "192.0.2.17" || rate.operation != providerDisableOperation || rate.user != "directory-owner" {
				t.Fatal("lost original browser custody or current quota identity")
			}
		})
	}
}

func TestProviderDisableHTTPRejectsBeforeNativeWork(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		mutate func(*http.Request)
		status int
	}{
		{"caller key", "", func(r *http.Request) { r.Header.Set("Idempotency-Key", "forbidden") }, 400},
		{"bearer mixed with cookie", "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") }, 400},
		{"cookie missing", "", func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"duplicate cookie", "", func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) }, 403},
		{"origin missing", "", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"origin mismatch", "", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403},
		{"duplicate origin", "", func(r *http.Request) { r.Header.Add("Origin", "https://tenant.example") }, 400},
		{"csrf missing", "", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"csrf duplicate", "", func(r *http.Request) { r.Header.Add("X-CSRF-Token", r.Header.Get("X-CSRF-Token")) }, 400},
		{"tenant mismatch", "", func(r *http.Request) { r.Host = "other.example" }, 403},
		{"query selector", "", func(r *http.Request) { r.URL.RawQuery = "providerID=other" }, 400},
		{"empty query", "", func(r *http.Request) { r.URL.ForceQuery = true }, 400},
		{"caller command", strings.Replace(providerDisableBody, `"expectedVersion":3`, `"expectedVersion":3,"commandID":"forbidden"`, 1), nil, 400},
		{"body key", strings.Replace(providerDisableBody, `"expectedVersion":3`, `"expectedVersion":3,"idempotencyKey":"forbidden"`, 1), nil, 400},
		{"organization override", strings.Replace(providerDisableBody, `"expectedVersion":3`, `"expectedVersion":3,"organizationID":"other"`, 1), nil, 400},
		{"duplicate field", strings.Replace(providerDisableBody, `"expectedVersion":3`, `"expectedVersion":3,"expectedVersion":4`, 1), nil, 400},
		{"case alias", strings.Replace(providerDisableBody, `"providerID"`, `"ProviderID"`, 1), nil, 400},
		{"zero version", strings.Replace(providerDisableBody, `"expectedVersion":3`, `"expectedVersion":0`, 1), nil, 400},
		{"exhausted version", strings.Replace(providerDisableBody, `"expectedVersion":3`, `"expectedVersion":18446744073709551615`, 1), nil, 400},
		{"null reason", strings.Replace(providerDisableBody, `"Retire this provider"`, `null`, 1), nil, 400},
		{"blank reason", strings.Replace(providerDisableBody, `"Retire this provider"`, `" "`, 1), nil, 400},
		{"control reason", strings.Replace(providerDisableBody, `"Retire this provider"`, `"reason\n"`, 1), nil, 400},
		{"long reason", strings.Replace(providerDisableBody, `Retire this provider`, strings.Repeat("é", 513), 1), nil, 400},
		{"unselected disposition", strings.Replace(providerDisableBody, `"drain"`, `"delete"`, 1), nil, 400},
		{"null disposition", strings.Replace(providerDisableBody, `"drain"`, `null`, 1), nil, 400},
		{"authority-bearing disposition", strings.Replace(providerDisableBody, `"drain"`, `{"mode":"drain","providerID":"other","activeTransactionCount":0}`, 1), nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, rate, request := providerDisableFixture(t)
			h, _ := providerDisableRouter(t, c)
			body := tc.body
			if body == "" {
				body = providerDisableBody
			}
			r := request(body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || owner.calls != 0 || rate.operation != "" {
				t.Fatalf("status=%d native=%d quota=%s: %s", w.Code, owner.calls, rate.operation, w.Body.String())
			}
		})
	}
}

func TestProviderDisableHTTPWithholdsUnresolvedOrForeignResults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*providerDisableTestOwner)
	}{
		{"unknown completion", func(o *providerDisableTestOwner) { o.result.Completion.Outcome = identity.CommitOutcomeUnknown }},
		{"not committed", func(o *providerDisableTestOwner) { o.result.Completion.Outcome = identity.CommitOutcomeNotCommitted }},
		{"missing completion", func(o *providerDisableTestOwner) { o.result.Completion = identity.CommandResult{} }},
		{"foreign tenant", func(o *providerDisableTestOwner) { o.result.Completion.Binding.TenantID = "other" }},
		{"foreign actor", func(o *providerDisableTestOwner) { o.result.Completion.Binding.UserID = "other" }},
		{"foreign provider", func(o *providerDisableTestOwner) { o.result.Completion.Binding.RecordID = "other" }},
		{"foreign operation", func(o *providerDisableTestOwner) { o.result.Completion.Binding.OperationID = providerUpdateOperation }},
		{"stale predecessor", func(o *providerDisableTestOwner) { o.result.Completion.Feature.BeforeVersion = 2 }},
		{"wrong successor", func(o *providerDisableTestOwner) { o.result.Completion.Feature.AfterVersion = 5 }},
		{"unbounded active count", func(o *providerDisableTestOwner) { o.result.ActiveTransactionCount = 1_000_001 }},
		{"no outcome", func(o *providerDisableTestOwner) { o.result.Disabled = false }},
		{"conflicting outcomes", func(o *providerDisableTestOwner) { o.result.Deleted = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, _, request := providerDisableFixture(t)
			tc.mutate(owner)
			h, _ := providerDisableRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerDisableBody))
			if w.Code != 503 || strings.Contains(w.Body.String(), "commandID") || strings.Contains(w.Body.String(), "disabled") {
				t.Fatalf("disclosed unsupported outcome: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestProviderDisableHTTPRateAndNativeDenial(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rate   error
		native error
		status int
	}{
		{"quota denied", identityhttp.ErrRateLimited, nil, 429},
		{"quota unavailable", errors.New("private quota detail"), nil, 503},
		{"fresh authorization denied", nil, sso.ErrForbidden, 403},
		{"stale provider version", nil, sso.ErrConflict, 409},
		{"native unavailable", nil, errors.New("private native detail"), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, rate, request := providerDisableFixture(t)
			rate.err, rate.retry, owner.err = tc.rate, 1500*time.Millisecond, tc.native
			h, _ := providerDisableRouter(t, c)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(providerDisableBody))
			if w.Code != tc.status || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "commandID") || (tc.rate != nil && owner.calls != 0) {
				t.Fatalf("status=%d native=%d: %s", w.Code, owner.calls, w.Body.String())
			}
			if (tc.status == 429 && w.Header().Get("Retry-After") != "2") || (tc.status != 429 && w.Header().Get("Retry-After") != "") {
				t.Fatal("Retry-After was absent or issued for a non-quota error")
			}
		})
	}
}

func TestProviderDisableHTTPAuthorityExpiryAndCancellation(t *testing.T) {
	for _, during := range []bool{false, true} {
		c, owner, _, request := providerDisableFixture(t)
		now := c.Now()
		c.Now = func() time.Time { return now }
		if during {
			owner.after = func() { now = now.Add(time.Minute) }
		} else {
			now = now.Add(time.Minute)
		}
		h, _ := providerDisableRouter(t, c)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(providerDisableBody))
		if w.Code == 200 || (!during && owner.calls != 0) {
			t.Fatal("expired primary observation admitted a result")
		}
	}
	c, owner, _, request := providerDisableFixture(t)
	r := request(providerDisableBody)
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	h, _ := providerDisableRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r.WithContext(ctx))
	if w.Code == 200 || owner.calls != 0 {
		t.Fatal("canceled request reached native work")
	}
}

func TestProviderDisableHTTPConstructorAndCustodyRedaction(t *testing.T) {
	c, _, _, _ := providerDisableFixture(t)
	for _, mutate := range []func(*ProviderDisableConfig){
		func(c *ProviderDisableConfig) { c.Owner = nil },
		func(c *ProviderDisableConfig) { var owner *providerDisableTestOwner; c.Owner = owner },
		func(c *ProviderDisableConfig) { c.AdminRate = nil },
		func(c *ProviderDisableConfig) { c.Sessions = nil },
		func(c *ProviderDisableConfig) { c.TrustedOrigins = nil },
		func(c *ProviderDisableConfig) { c.Now = nil },
		func(c *ProviderDisableConfig) { c.MaximumDuration = 0 },
	} {
		copy := c
		mutate(&copy)
		if _, err := NewProviderDisableFeature(copy); err == nil {
			t.Fatal("accepted missing required authority")
		}
	}
	browser := ProviderDisableBrowser{TenantID: "private-tenant"}
	if _, err := json.Marshal(browser); !errors.Is(err, session.ErrSecretSerialization) || strings.Contains(fmt.Sprintf("%+v", browser), "private-tenant") {
		t.Fatal("browser custody disclosed")
	}
}

func TestProviderDisableHTTPExactNativeBounds(t *testing.T) {
	for _, count := range []uint32{0, 1_000_000} {
		c, owner, _, request := providerDisableFixture(t)
		owner.result.ActiveTransactionCount = count
		h, _ := providerDisableRouter(t, c)
		// 512 two-byte runes establish the native byte ceiling, not a
		// transport-only ASCII or character-count approximation.
		reason := " " + strings.Repeat("é", 511) + " "
		body := strings.Replace(providerDisableBody, "Retire this provider", reason, 1)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(body))
		if w.Code != 200 || owner.request.Reason != reason || !strings.Contains(w.Body.String(), fmt.Sprintf(`"activeTransactionCount":%d`, count)) {
			t.Fatalf("valid native boundary rejected: %d %s", w.Code, w.Body.String())
		}
	}
}

func TestProviderDisableHTTPWireAndOptIn(t *testing.T) {
	c, _, _, request := providerDisableFixture(t)
	feature, err := NewProviderDisableFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	operations := feature.Operations()
	if len(operations) != 1 || operations[0].Route.Path != providerDisablePath || operations[0].Record.Idempotency != "repeat" || operations[0].Record.RatePolicy != "rate.admin" {
		t.Fatal("changed canonical disable-only repeat/admin selection")
	}
	h, document := providerDisableRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(providerDisableBody))
	var definition, output map[string]any
	if w.Code != 200 || json.Unmarshal(operations[0].Wire.Definition, &definition) != nil || json.Unmarshal(w.Body.Bytes(), &output) != nil || !strings.Contains(string(document.JSON()), `"operationId":"identity.sso.provider.disable"`) {
		t.Fatal("invalid selected OpenAPI or response")
	}
	if definition["parameters"] != nil {
		t.Fatal("repeat action advertised a caller key or command")
	}
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if body["additionalProperties"] != false || len(body["properties"].(map[string]any)) != 4 || len(body["required"].([]any)) != 4 {
		t.Fatal("wire lost closed required request fields")
	}
	result := definition["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if result["additionalProperties"] != false || len(output) != len(result["properties"].(map[string]any)) {
		t.Fatal("response does not match documented closed projection")
	}
	for _, name := range result["required"].([]any) {
		if _, present := output[name.(string)]; !present {
			t.Fatal("missing documented output", name)
		}
	}
	completion := output["completion"].(map[string]any)
	if len(completion) != 2 || completion["outcome"] != "committed" {
		t.Fatal("unsafe native receipt projection")
	}
	for _, path := range []string{"/v1/sso/provider/enable", "/v1/sso/provider/delete", "/v1/sso/provider/update", "/v1/sso/provider/credentials-rotate"} {
		r := request(providerDisableBody)
		r.URL.Path, r.RequestURI = path, path
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Fatal("disable opt-in exposed another provider operation", path)
		}
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	off, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	off.ServeHTTP(w, request(providerDisableBody))
	if w.Code != 404 || strings.Contains(string(doc.JSON()), providerDisablePath) {
		t.Fatal("disable route or document was not opt-in")
	}
}

func FuzzProviderDisableDecode(f *testing.F) {
	f.Add(providerDisableBody)
	f.Add(`{"providerID":"configured-provider","expectedVersion":3,"reason":null,"activeTransactionDisposition":"revoke"}`)
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 32768 {
			return
		}
		var body map[string]json.RawMessage
		if json.Unmarshal([]byte(input), &body) != nil {
			return
		}
		request, err := providerDisableDecode(body)
		if err == nil && request.Validate() != nil {
			t.Fatal("decode admitted an invalid native request")
		}
	})
}
