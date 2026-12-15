package sessionhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

// The unit boundary exercises the real scoped issuer, not native capability
// authority. Reference integration separately proves genuine grant verification.
type ssoRecoveryPreAuthOwner struct {
	issuer      *session.PreAuthIssuer
	request     sessionhttp.SSORecoveryPreAuthRequest
	calls       int
	mode        string
	afterReveal func()
}

func (o *ssoRecoveryPreAuthOwner) BeginSSORecoveryPreAuth(ctx context.Context, r sessionhttp.SSORecoveryPreAuthRequest) (sessionhttp.SSORecoveryPreAuthResult, error) {
	o.calls++
	o.request = r
	if r.Proof.Transfer(ctx, func(context.Context, []byte) error { return nil }) != nil {
		return sessionhttp.SSORecoveryPreAuthResult{}, errors.New("proof unavailable")
	}
	p, err := o.issuer.PrepareSSORecovery(session.PreAuthPrepareInput{CommandID: r.CommandID, TenantID: r.TenantID, CorrelationID: string(r.CommandID)}, session.SSORecoveryPreAuthScope{OrganizationID: r.OrganizationID, RecipientID: "recipient-a", PolicyVersion: r.PolicyVersion, CapabilityID: "grant-a"})
	if err != nil {
		return sessionhttp.SSORecoveryPreAuthResult{}, err
	}
	out, err := o.issuer.Issue(ctx, p)
	result := sessionhttp.SSORecoveryPreAuthResult{CommandID: out.CommandID, CommitOutcome: out.CommitOutcome, Flow: out.Flow, Replayed: out.Replayed, RetryAfter: out.RetryAfter}
	result.Reveal = func(ctx context.Context, use func(context.Context, session.Token, http.Cookie) error) error {
		if o.mode == "cancelled-before-callback" {
			borrowed, cancel := context.WithCancel(ctx)
			cancel()
			return use(borrowed, out.Token, out.Cookie)
		}
		if o.mode == "native-reveal-lifetime" {
			// Reference lends a deadline-bounded child only during the callback,
			// then closes it on every Reveal return, including normal success.
			deadline, ok := ctx.Deadline()
			if !ok {
				return errors.New("unbounded native reveal")
			}
			borrowed, done := context.WithDeadline(ctx, deadline)
			defer done()
			if err := use(borrowed, out.Token, out.Cookie); err != nil {
				return err
			}
			if o.afterReveal != nil {
				o.afterReveal()
			}
			return borrowed.Err()
		}
		cookie := out.Cookie
		switch o.mode {
		case "wrong-cookie":
			cookie.Name = "__Host-identity_flow"
		case "lax":
			cookie.SameSite = http.SameSiteLaxMode
		case "long-cookie":
			cookie.MaxAge = 301
		case "filled-cookie":
			cookie.Value = "forbidden"
		}
		if e := use(ctx, out.Token, cookie); e != nil {
			return e
		}
		if o.afterReveal != nil {
			o.afterReveal()
		}
		if o.mode == "double-reveal" {
			return use(ctx, out.Token, cookie)
		}
		if o.mode == "reveal-error" {
			return errors.New("private diagnostic")
		}
		return nil
	}
	switch o.mode {
	case "unknown":
		result.CommitOutcome = identity.CommitOutcomeUnknown
	case "replay":
		result.Replayed = true
	case "wrong-command":
		result.CommandID = "AgICAgICAgICAgICAgICAg"
	case "error":
		return result, errors.New("private diagnostic")
	case "no-reveal":
		result.Reveal = nil
	case "conflict":
		result.CommitOutcome = identity.CommitOutcomeConflict
	case "wrong-org":
		spec, _ := out.Flow.SSORecoveryBindings()
		spec.Scope.OrganizationID = "other-org"
		result.Flow, _ = session.NewSSORecoveryPreAuthTransaction(spec)
	}
	return result, err
}

type ssoRecoveryPreAuthExecutor struct{}

func (*ssoRecoveryPreAuthExecutor) ExecutePreAuthIssuance(_ context.Context, c session.PreAuthIssueCommand) (session.PreAuthIssueExecution, error) {
	s, err := c.Record.SSORecoveryBindings()
	if err != nil {
		return session.PreAuthIssueExecution{}, err
	}
	b := s.Transaction.Binding
	op := session.PreAuthIssueOperation()
	return session.PreAuthIssueExecution{Receipt: identity.CommandResult{Binding: identity.CommandBinding{CommandID: c.CommandID, TenantID: b.Intent.TenantID, AnonymousFlowID: string(b.ID), ActorID: "recovery-service", ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, RecordID: string(b.ID), PolicyID: b.Intent.PolicyID, PolicyVersion: b.Intent.PolicyVersion, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: c.CorrelationID}, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: op, AfterVersion: 1}}}, nil
}
func (*ssoRecoveryPreAuthExecutor) RecoverPreAuthIssue(context.Context, identity.RecoveryQuery) (identity.CommandResult, error) {
	return identity.CommandResult{}, errors.New("not selected")
}

func ssoRecoveryPreAuthFixture(t *testing.T) (sessionhttp.PreAuthConfig, *ssoRecoveryPreAuthOwner, string) {
	t.Helper()
	c, _, _ := preAuthHTTPFixture(t)
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := session.NewSSORecoveryPreAuthIssuer(&ssoRecoveryPreAuthExecutor{}, session.PreAuthIssuerConfig{ActorID: "recovery-service", Purpose: session.PreAuthSSORecovery, Action: session.SSORecoveryPreAuthAction, Origin: string(c.Origin), PolicyID: "recovery-policy", PolicyVersion: 3, Clock: clock(c.Now), MaximumDuration: time.Second, FlowTTL: 5 * time.Minute, LookupKey: key, TokenSize: 32})
	if err != nil {
		t.Fatal(err)
	}
	owner := &ssoRecoveryPreAuthOwner{issuer: issuer}
	c.SSORecovery = &sessionhttp.SSORecoveryPreAuthConfig{Owner: owner, PolicyID: "recovery-policy", PolicyVersion: 3}
	signer, err := capability.NewHMACSHA256Signer("test-key", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	now := c.Now()
	wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, ID: "grant-a", Issuer: "https://issuer.example", Tenant: "tenant-a", Subject: "recipient-a", Audiences: []string{"sso-recovery"}, Resource: "organization/org-a", Operation: session.SSORecoveryPreAuthAction, IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(15 * time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"method": "sso-recovery", "organizationID": "org-a", "policyVersion": uint64(7), "proof": wire})
	if err != nil {
		t.Fatal(err)
	}
	return c, owner, string(body)
}

func TestSSORecoveryPreAuthExplicitGrantBoundStrictCookie(t *testing.T) {
	c, owner, body := ssoRecoveryPreAuthFixture(t)
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(body))
	var out sessionhttp.PreAuthResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Issued || out.CommitOutcome != "committed" || out.FlowID == "" {
		t.Fatalf("scoped browser bootstrap unavailable: status=%d", w.Code)
	}
	if owner.calls != 1 || owner.request.OrganizationID != "org-a" || owner.request.PolicyVersion != 7 || owner.request.Origin != string(c.Origin) || owner.request.CommandID == "" || owner.request.TenantID == "" {
		t.Fatal("trusted original scope not retained")
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("must deliver only recovery flow")
	}
	cookie := cookies[0]
	if cookie.Name != "__Host-identity_sso_recovery_flow" || cookie.SameSite != http.SameSiteStrictMode || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || cookie.MaxAge != 300 || cookie.Expires.Sub(c.Now()) != 5*time.Minute {
		t.Fatal("isolated strict five-minute flow missing")
	}
	if strings.Contains(w.Body.String(), cookie.Value) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("credential escaped cookie custody")
	}
}

func TestSSORecoveryPreAuthNativeRevealChildEndsOnSuccessfulReturn(t *testing.T) {
	c, owner, body := ssoRecoveryPreAuthFixture(t)
	owner.mode = "native-reveal-lifetime"
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(body))
	var out sessionhttp.PreAuthResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Issued || out.CommitOutcome != "committed" {
		t.Fatalf("normal native child cleanup prevented committed delivery: status=%d", w.Code)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-identity_sso_recovery_flow" || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].MaxAge != 300 {
		t.Fatal("normal native child cleanup lost isolated cookie")
	}
}

func TestSSORecoveryPreAuthParentCancellationAndCallbackErrorWithholdStagedCookie(t *testing.T) {
	for _, mode := range []string{"parent-cancel", "callback-error", "owner-error-after-callback"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, body := ssoRecoveryPreAuthFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "parent-cancel" {
				owner.afterReveal = cancel
			} else if mode == "owner-error-after-callback" {
				owner.mode = "reveal-error"
			} else {
				owner.mode = "wrong-cookie"
			}
			h, err := sessionhttp.NewPreAuthHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, preAuthHTTPRequest(body).WithContext(ctx))
			if w.Code == http.StatusOK || len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), "private diagnostic") {
				t.Fatal("failed callback or cancelled parent delivered partial custody", w.Code)
			}
		})
	}
}

func TestSSORecoveryPreAuthClosedSelectionAndNativeFailureWithholdCookies(t *testing.T) {
	for _, mode := range []string{"unknown", "replay", "wrong-command", "error", "no-reveal", "conflict", "wrong-org", "wrong-cookie", "lax", "long-cookie", "filled-cookie", "double-reveal", "reveal-error", "cancelled-before-callback"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, body := ssoRecoveryPreAuthFixture(t)
			owner.mode = mode
			h, err := sessionhttp.NewPreAuthHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, preAuthHTTPRequest(body))
			if w.Code == 200 || len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), "private diagnostic") {
				t.Fatal("failed native delivery escaped", w.Code)
			}
		})
	}
	for _, mode := range []string{"disabled", "unknown-member", "remember", "identifier", "missing-proof", "null-proof", "null-policy", "zero-policy", "terminal-policy", "duplicate", "case-alias", "query", "authorization", "idempotency", "origin", "host"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, body := ssoRecoveryPreAuthFixture(t)
			switch mode {
			case "disabled":
				c.SSORecovery = nil
			case "unknown-member":
				body = strings.TrimSuffix(body, "}") + `,"callbackURL":"https://evil.example"}`
			case "remember":
				body = strings.TrimSuffix(body, "}") + `,"remember":false}`
			case "identifier":
				body = strings.TrimSuffix(body, "}") + `,"identifier":"target"}`
			case "missing-proof":
				var b map[string]any
				_ = json.Unmarshal([]byte(body), &b)
				delete(b, "proof")
				raw, _ := json.Marshal(b)
				body = string(raw)
			case "null-proof":
				var b map[string]any
				_ = json.Unmarshal([]byte(body), &b)
				b["proof"] = nil
				raw, _ := json.Marshal(b)
				body = string(raw)
			case "null-policy":
				body = strings.Replace(body, `"policyVersion":7`, `"policyVersion":null`, 1)
			case "zero-policy":
				body = strings.Replace(body, `"policyVersion":7`, `"policyVersion":0`, 1)
			case "terminal-policy":
				body = strings.Replace(body, `"policyVersion":7`, `"policyVersion":18446744073709551615`, 1)
			case "duplicate":
				body = strings.TrimSuffix(body, "}") + `,"method":"sso-recovery"}`
			case "case-alias":
				body = strings.TrimSuffix(body, "}") + `,"Method":"sso-recovery"}`
			}
			h, err := sessionhttp.NewPreAuthHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			r := preAuthHTTPRequest(body)
			switch mode {
			case "query":
				r.URL.RawQuery = "proof=x"
			case "authorization":
				r.Header.Set("Authorization", "Bearer x")
			case "idempotency":
				r.Header.Set("Idempotency-Key", "external")
			case "origin":
				r.Header.Set("Origin", "https://evil.example")
			case "host":
				r.Host = "evil.example"
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == 200 || owner.calls != 0 || len(w.Result().Cookies()) != 0 {
				t.Fatal("untrusted initiation admitted", w.Code)
			}
		})
	}
}

func TestSSORecoveryPreAuthDeliveryNeverExtendsOriginalExpiry(t *testing.T) {
	for _, elapsed := range []time.Duration{30 * time.Second, 5 * time.Minute} {
		t.Run(elapsed.String(), func(t *testing.T) {
			c, owner, body := ssoRecoveryPreAuthFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			owner.afterReveal = func() { now = now.Add(elapsed) }
			h, err := sessionhttp.NewPreAuthHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, preAuthHTTPRequest(body))
			if elapsed == 5*time.Minute {
				if w.Code == 200 || len(w.Result().Cookies()) != 0 {
					t.Fatal("expired native disclosure delivered")
				}
				return
			}
			cookies := w.Result().Cookies()
			if w.Code != 200 || len(cookies) != 1 || cookies[0].MaxAge != 270 || cookies[0].Expires.Sub(now) != 270*time.Second {
				t.Fatal("delayed delivery renewed original flow", w.Code)
			}
		})
	}
}

func TestSSORecoveryPreAuthRedactsCustody(t *testing.T) {
	for _, v := range []any{sessionhttp.SSORecoveryPreAuthConfig{}, sessionhttp.SSORecoveryPreAuthRequest{OrganizationID: "sensitive-org"}, sessionhttp.SSORecoveryPreAuthResult{}} {
		if !strings.Contains(fmt.Sprintf("%+v", v), "redacted") {
			t.Fatal("diagnostic traversal")
		}
		if _, err := json.Marshal(v); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("implicit export allowed")
		}
	}
}

func TestSSORecoveryPreAuthSharesAdmissionWithoutDeviceOrDefaultFallback(t *testing.T) {
	c, owner, body := ssoRecoveryPreAuthFixture(t)
	base := c.Service.(*preAuthOwner)
	feature, err := sessionhttp.NewPreAuthFeatureWithBrowserDevice(c, browserDeviceHTTPConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc.JSON()), "__Host-identity_sso_recovery_flow") {
		t.Fatal("selected wire contract missing")
	}
	for i := 0; i < 20; i++ {
		r := preAuthHTTPRequest(body)
		r.AddCookie(&http.Cookie{Name: "__Host-identity_device", Value: "malformed-ambient"})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].Name != "__Host-identity_sso_recovery_flow" {
			t.Fatal("recovery borrowed or issued ordinary device custody", w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(body))
	if w.Code != 429 || owner.calls != 20 || base.prepares.Load() != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatal("shared admission did not bound recovery bootstrap", w.Code)
	}
	// The default is still the existing login profile; the same exhausted IP
	// budget applies to it rather than falling back to an unmetered owner.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest("{}"))
	if w.Code != 429 || base.prepares.Load() != 0 {
		t.Fatal("default flow bypassed shared budget", w.Code)
	}
}

func TestSSORecoveryPreAuthSelectedSchemaMatchesRuntime(t *testing.T) {
	c, _, body := ssoRecoveryPreAuthFixture(t)
	f, err := sessionhttp.NewPreAuthFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal(err)
	}
	document, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := document.Raw()
	for _, key := range []string{"paths", "/v1/session/preauth-issue", "post", "requestBody", "content", "application/json", "schema"} {
		var ok bool
		node, ok = node.Lookup(key)
		if !ok {
			t.Fatal("request schema missing")
		}
	}
	for _, tc := range []struct {
		name  string
		body  string
		valid bool
	}{
		{"scoped", body, true},
		{"default", "{}", true},
		{"remember", strings.TrimSuffix(body, "}") + `,"remember":false}`, false},
		{"unknown-method", strings.Replace(body, `"method":"sso-recovery"`, `"method":"unknown"`, 1), false},
		{"null-policy", strings.Replace(body, `"policyVersion":7`, `"policyVersion":null`, 1), false},
		{"organization-space", strings.Replace(body, `"organizationID":"org-a"`, `"organizationID":"org a"`, 1), false},
		{"organization-unicode", strings.Replace(body, `"organizationID":"org-a"`, `"organizationID":"örg-a"`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, preAuthHTTPRequest(tc.body))
			if (w.Code == http.StatusOK) != tc.valid || !tc.valid && len(w.Result().Cookies()) != 0 {
				t.Fatal("runtime accepted malformed selection or rejected valid selection", w.Code)
			}
			instance, err := parse.JSON(t.Context(), strings.NewReader(tc.body), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			report, err := validate.SchemaInstance(t.Context(), document, node, instance, validate.InstanceOptions{Direction: validate.DirectionRequest})
			if err != nil || report.Valid() != tc.valid {
				t.Fatal("selected request contract differs from runtime", err, report.Diagnostics())
			}
		})
	}
}

func TestSSORecoveryPreAuthConfigurationIsExplicitAndFrozen(t *testing.T) {
	for _, mode := range []string{"nil-owner", "typed-nil-owner", "empty-policy", "zero-policy", "method-conflict"} {
		t.Run(mode, func(t *testing.T) {
			c, _, _ := ssoRecoveryPreAuthFixture(t)
			switch mode {
			case "nil-owner":
				c.SSORecovery.Owner = nil
			case "typed-nil-owner":
				var owner *ssoRecoveryPreAuthOwner
				c.SSORecovery.Owner = owner
			case "empty-policy":
				c.SSORecovery.PolicyID = ""
			case "zero-policy":
				c.SSORecovery.PolicyVersion = 0
			case "method-conflict":
				c.Methods = []sessionhttp.PreAuthMethod{{Name: "sso-recovery", Service: c.Service, Action: c.Action, PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion}}
			}
			if _, err := sessionhttp.NewPreAuthHandler(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid selected owner accepted", err)
			}
		})
	}
	c, owner, body := ssoRecoveryPreAuthFixture(t)
	base := c.Service.(*preAuthOwner)
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	c.SSORecovery.Owner = nil
	c.SSORecovery.PolicyID = "mutated"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(body))
	if w.Code != 200 || owner.calls != 1 {
		t.Fatal("borrowed configuration was not frozen", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest("{}"))
	if w.Code != 200 || base.prepares.Load() != 1 || owner.calls != 1 || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].Name != "__Host-identity_flow" {
		t.Fatal("recovery became the default profile", w.Code)
	}
}

func FuzzSSORecoveryPreAuthSelection(f *testing.F) {
	for _, seed := range []string{
		`{"method":"sso-recovery","organizationID":"org-a","policyVersion":7,"proof":null}`,
		`{"method":"sso-recovery","organizationID":"org-a","policyVersion":7,"proof":"malformed"}`,
		`{"method":"sso-recovery","Method":"sso-recovery","organizationID":"org-a","policyVersion":7,"proof":"malformed"}`,
		`{"method":"sso-recovery","organizationID":"org-a","policyVersion":18446744073709551615,"proof":"malformed"}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 32768 {
			t.Skip()
		}
		c, owner, _ := ssoRecoveryPreAuthFixture(t)
		h, err := sessionhttp.NewPreAuthHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, preAuthHTTPRequest(body))
		if w.Code != http.StatusOK {
			if len(w.Result().Cookies()) != 0 {
				t.Fatal("rejected initiation delivered custody")
			}
			return
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatal("successful initiation has mixed custody")
		}
		if owner.calls == 1 && (cookies[0].Name != "__Host-identity_sso_recovery_flow" || cookies[0].SameSite != http.SameSiteStrictMode) {
			t.Fatal("selected recovery delivered ordinary custody")
		}
		if owner.calls == 0 && cookies[0].Name != "__Host-identity_flow" {
			t.Fatal("unselected recovery became default")
		}
	})
}
