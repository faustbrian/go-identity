//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferenceDurableLastLoginPreferencesHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionDurableLastLogin: true})
}

func TestReferenceDurableLastLoginHTTPPreferencesHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, sessionDurableLastLogin: true, sessionDurableLastLoginHTTP: true,
	})
}

const durableLastLoginHTTPPrefix = "/v1/session/last-method-durable-"

func assertReferenceDurableLastLoginHTTPUnselected(t *testing.T, ctx context.Context, client *http.Client, base string) {
	t.Helper()
	for _, action := range []string{"read", "opt-in", "clear", "withdraw"} {
		method := http.MethodPost
		if action == "read" {
			method = http.MethodGet
		}
		req, err := http.NewRequestWithContext(ctx, method, base+durableLastLoginHTTPPrefix+action, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("native-only selection exposed durable route %s: %d", action, resp.StatusCode)
		}
	}
}

func proveReferenceDurableLastLoginHTTP(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, proof string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	call := func(method, suffix, requestOrigin, csrf, key string, selected []*http.Cookie, want int) map[string]any {
		t.Helper()
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader("{}")
		}
		req, err := http.NewRequestWithContext(ctx, method, base+durableLastLoginHTTPPrefix+suffix, body)
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			req.Header.Set("Origin", requestOrigin)
			req.Header.Set("Content-Type", "application/json")
			if csrf != "" {
				req.Header.Set("X-CSRF-Token", csrf)
			}
			if key != "" {
				req.Header.Set("Idempotency-Key", key)
			}
		}
		for _, cookie := range selected {
			req.AddCookie(cookie)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want || len(resp.Cookies()) != 0 || resp.Header.Get("X-CSRF-Token") != "" || !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
			t.Fatalf("durable %s status %d, want %d, no-store without credentials", suffix, resp.StatusCode, want)
		}
		out := map[string]any{}
		if want == http.StatusOK && json.NewDecoder(resp.Body).Decode(&out) != nil {
			t.Fatalf("malformed durable %s response", suffix)
		}
		return out
	}
	read := func(selected []*http.Cookie, consent, observed bool) {
		t.Helper()
		got := call(http.MethodGet, "read?method=password", "", "", "", selected, http.StatusOK)
		if got["consented"] != consent || got["observed"] != observed || got["matches"] != observed ||
			observed && (len(got) != 4 || got["method"] != "password") || !observed && len(got) != 3 {
			t.Fatal("incorrect advisory method projection")
		}
	}
	change := func(action, key, csrf string, selected []*http.Cookie) string {
		t.Helper()
		got := call(http.MethodPost, action, origin, csrf, key, selected, http.StatusOK)
		id, _ := got["commandID"].(string)
		if _, err := identity.ParseCommandID(id); err != nil || len(got) != 2 || got["commitOutcome"] != "committed" {
			t.Fatal("preference returned anything other than original outcome and correlation", err)
		}
		return id
	}
	const key = "durable-reference-journey"
	call(http.MethodGet, "read", "", "", "", nil, http.StatusUnauthorized)
	read(cookies, false, false)
	call(http.MethodPost, "opt-in", "https://foreign.example", proof, key, cookies, http.StatusForbidden)
	call(http.MethodPost, "opt-in", origin, "", key, cookies, http.StatusForbidden)
	call(http.MethodPost, "opt-in", origin, proof, "", cookies, http.StatusBadRequest)
	read(cookies, false, false)
	original := change("opt-in", key, proof, cookies)
	read(cookies, true, false)
	next, nextProof := fresh()
	read(next, true, true)
	call(http.MethodPost, "opt-in", origin, nextProof, key, next, http.StatusConflict)
	call(http.MethodPost, "clear", origin, proof, key, next, http.StatusForbidden)
	read(next, true, true)
	if clear := change("clear", key, nextProof, next); clear == original {
		t.Fatal("separate preference actions shared one request-key mapping")
	}
	read(next, true, false)
	later, laterProof := fresh()
	read(later, true, true)
	change("withdraw", key, laterProof, later)
	read(later, false, false)
	if retry := change("opt-in", key, proof, cookies); retry != original {
		t.Fatal("retry replaced original command history")
	}
	last, _ := fresh()
	read(last, false, false)
}

func configureReferenceDurableLastLogin(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.Session == nil || c.PasswordSignin == nil || c.HTTPPasswordSignin == nil {
		t.Fatal("durable login acceptance requires the real baseline password graph")
	}
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "reference.durable-last-login", NoticeVersion: "login-method.explicit.1",
		Methods: []session.LoginMethodID{"password"}, Retention: 72 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Session.LastLoginMethodHistory = true
	c.Session.LastLoginMethod = &policy
}

func proveReferenceDurableLastLogin(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	service, err := features.SessionLastLoginMethods()
	if err != nil {
		t.Fatal("selected durable service missing", err)
	}
	primary, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	attributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	adopt := func(cookies []*http.Cookie, proof string) (session.GetRequest, session.CSRFToken, session.SessionSpec) {
		t.Helper()
		if len(cookies) != 1 || cookies[0].Name != attributes.Name {
			t.Fatal("durable native selection changed the browser cookie profile")
		}
		token, err := session.ParseToken(cookies[0].Value)
		if err != nil {
			t.Fatal("origin session cookie malformed")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		source := session.GetRequest{TenantID: otpTenant, Credential: credential}
		observed, err := primary.Get(ctx, source)
		if err != nil || !observed.Authenticated {
			t.Fatal("browser response did not establish the real primary session", err)
		}
		owner, err := observed.Session.Bindings()
		if err != nil || owner.UserID != user || owner.Authentication.Proof.Method != "password" {
			t.Fatal("durable selection changed the original authenticated owner", err)
		}
		csrf, err := session.ParseCSRFToken(proof)
		if err != nil {
			t.Fatal("native synchronizer missing")
		}
		return source, csrf, owner
	}
	read := func(source session.GetRequest, consent, matches bool) session.LastLoginMethodReadResult {
		t.Helper()
		got, err := service.Read(ctx, session.LastLoginMethodReadRequest{TenantID: source.TenantID, Credential: source.Credential, CorrelationID: "durable-last-login"})
		if err != nil || got.Consented != consent || got.Resolution.Matches("password") != matches || !got.ValidUntil.After(time.Now()) {
			t.Fatal("unexpected consent or observation from the native Reference",
				got.Consented, got.Resolution.Observed, err)
		}
		return got
	}
	prepare := func(source session.GetRequest, proof session.CSRFToken, kind session.LastLoginMethodPreferenceKind) reference.SessionLastLoginMethodPreferenceRequest {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return reference.SessionLastLoginMethodPreferenceRequest{Source: source, Proof: proof, Kind: kind, CommandID: id, CorrelationID: string(id)}
	}
	change := func(req reference.SessionLastLoginMethodPreferenceRequest) {
		t.Helper()
		got, err := service.Change(ctx, req)
		if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.Binding.CommandID != req.CommandID || got.Binding.UserID != user {
			t.Fatal("original browser preference did not commit", got.Outcome, err)
		}
	}
	original, proof, _ := adopt(cookies, csrf)
	read(original, false, false)
	denied, err := service.Change(ctx, prepare(original, session.CSRFToken{}, session.LastLoginMethodOptIn))
	if !errors.Is(err, session.ErrCSRFDenied) || denied.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("missing original synchronizer admitted durable opt-in", err)
	}
	read(original, false, false)
	optIn := prepare(original, proof, session.LastLoginMethodOptIn)
	change(optIn)
	read(original, true, false)
	current, currentProof, owner := adopt(fresh())
	got := read(current, true, true)
	if got.Resolution.Method != "password" || owner.Authentication.Proof.IssuedAt.IsZero() {
		t.Fatal("fresh real password sign-in did not record its selected method")
	}
	change(prepare(current, currentProof, session.LastLoginMethodClear))
	read(current, true, false)
	later, laterProof, _ := adopt(fresh())
	read(later, true, true)
	change(prepare(later, laterProof, session.LastLoginMethodWithdraw))
	read(later, false, false)
	change(optIn)
	read(later, false, false)
	last, _, _ := adopt(fresh())
	read(last, false, false)
}
