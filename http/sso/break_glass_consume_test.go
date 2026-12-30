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

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

// Native authorization, durable consumption and restricted-session validation
// belong to the separate composed Reference tests, not these transport probes.
type consumeTestOwner struct {
	observed, consumed     int
	request                BreakGlassConsumeRequest
	observation            BreakGlassConsumeObservation
	result                 BreakGlassConsumeResult
	observeErr, consumeErr error
	after                  func()
}

func (o *consumeTestOwner) ObserveBreakGlassConsume(ctx context.Context, r BreakGlassConsumeRequest) (BreakGlassConsumeObservation, error) {
	if _, ok := ctx.Deadline(); !ok {
		return BreakGlassConsumeObservation{}, errors.New("unbounded")
	}
	o.observed++
	o.request = r
	return o.observation, o.observeErr
}
func (o *consumeTestOwner) ConsumeBreakGlass(_ context.Context, r BreakGlassConsumeRequest) (BreakGlassConsumeResult, error) {
	o.consumed++
	if r != o.request {
		return BreakGlassConsumeResult{}, errors.New("changed input")
	}
	if o.after != nil {
		o.after()
	}
	return o.result, o.consumeErr
}

type consumeTestRate struct {
	calls int
	user  identity.UserID
	err   error
	retry time.Duration
}

func (*consumeTestRate) Configured() bool { return true }
func (a *consumeTestRate) AdmitBreakGlassConsume(_ context.Context, f identityhttp.NetworkFacts, op string, user identity.UserID) (time.Duration, error) {
	if !f.Valid() || op != "identity.sso.break-glass.consume" {
		return 0, identityhttp.ErrInvalidInput
	}
	a.calls++
	a.user = user
	return a.retry, a.err
}

func consumeFixture(t testing.TB) (BreakGlassConsumeConfig, *consumeTestOwner, *consumeTestRate, func(string) *http.Request, string) {
	t.Helper()
	base, _, _ := discoveryFixture(t)
	base.Network.Limits.MaximumBodyBytes = 8192
	base.Network.Limits.MaximumDecodedBytes = 8192
	base.Network.Limits.MaximumFields = 8
	now := base.Now()
	owner := &consumeTestOwner{observation: BreakGlassConsumeObservation{Recipient: "native-recipient", ExpiresAt: now.Add(4 * time.Minute)}, result: BreakGlassConsumeResult{RecoverySessionID: "AQEBAQEBAQEBAQEBAQEBAQ", AuditID: "use-audit", ExpiresAt: now.Add(4 * time.Minute)}}
	owner.result.Reveal = func(ctx context.Context, use func(context.Context, session.Token, session.CSRFToken) error) error {
		token, _ := session.ParseToken("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI")
		csrf, _ := session.ParseCSRFToken("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM")
		return use(ctx, token, csrf)
	}
	rate := &consumeTestRate{}
	cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_sso_recovery", SameSite: http.SameSiteStrictMode})
	csrf, _ := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_sso_recovery_csrf", SameSite: http.SameSiteStrictMode})
	config := BreakGlassConsumeConfig{Network: base.Network, TenantID: testTenant, Origin: "https://tenant.example", Cookie: cookie, CSRFCookie: csrf, AdminRate: rate, Owner: owner, Now: base.Now, MaximumDuration: time.Second}
	signer, err := capability.NewHMACSHA256Signer("transport-test", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.Issue(t.Context(), capability.Payload{Version: 1, ID: "grant", Issuer: "https://issuer.example", Tenant: string(testTenant), Subject: "native-recipient", Audiences: []string{"sso-recovery"}, Resource: "org-a", Operation: session.SSORecoveryPreAuthAction, IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(15 * time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"organizationID": "org-a", "policyVersion": uint64(7), "capability": proof, "preAuthID": "AQEBAQEBAQEBAQEBAQEBAQ"})
	if err != nil {
		t.Fatal(err)
	}
	request := func(body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/v1/sso/break-glass/consume", strings.NewReader(body))
		r.Host, r.TLS, r.RemoteAddr = "tenant.example", &tls.ConnectionState{}, "192.0.2.17:32100"
		r.Header.Set("Origin", "https://tenant.example")
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "__Host-identity_sso_recovery_flow", Value: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"})
		return r
	}
	return config, owner, rate, request, string(body)
}

func consumeHandler(t *testing.T, c BreakGlassConsumeConfig) http.Handler {
	t.Helper()
	h, err := NewBreakGlassConsumeHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestBreakGlassConsumeDeliversOnlyFreshRestrictedRecovery(t *testing.T) {
	c, o, a, request, body := consumeFixture(t)
	w := httptest.NewRecorder()
	consumeHandler(t, c).ServeHTTP(w, request(body))
	if w.Code != 200 {
		t.Fatalf("fresh redemption denied: status=%d body=%s", w.Code, w.Body.String())
	}
	var out map[string]json.RawMessage
	if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out) != 4 || string(out["recoverySessionID"]) != `"AQEBAQEBAQEBAQEBAQEBAQ"` || string(out["auditID"]) != `"use-audit"` || string(out["commitOutcome"]) != `"committed"` {
		t.Fatal("fresh native metadata lost or additional output exposed")
	}
	if o.observed != 1 || o.consumed != 1 || a.calls != 1 || a.user != "native-recipient" || o.request.TenantID != testTenant || o.request.Origin != string(c.Origin) || o.request.OrganizationID != "org-a" || o.request.PolicyVersion != 7 || o.request.PreAuthID != "AQEBAQEBAQEBAQEBAQEBAQ" {
		t.Fatal("validated native scope or observed recipient was replaced")
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 3 {
		t.Fatalf("expected only recovery pair and original flow deletion: %d", len(cookies))
	}
	for i, cookie := range cookies {
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.SameSite != http.SameSiteStrictMode || cookie.Partitioned {
			t.Fatal("unsafe recovery cookie")
		}
		if i < 2 && (cookie.MaxAge != 240 || !cookie.Expires.Equal(o.result.ExpiresAt)) {
			t.Fatal("cookie expiry was extended beyond native receipt")
		}
	}
	if cookies[0].Name != "__Host-identity_sso_recovery" || !cookies[0].HttpOnly || cookies[1].Name != "__Host-identity_sso_recovery_csrf" || cookies[1].HttpOnly || cookies[2].Name != "__Host-identity_sso_recovery_flow" || cookies[2].MaxAge != -1 {
		t.Fatal("ordinary session or incorrect recovery custody delivered")
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || strings.Contains(w.Body.String(), "cap1.") || w.Header().Get("Location") != "" {
		t.Fatal("unsafe recovery response")
	}
}

func TestBreakGlassConsumeAllowsNativeBorrowedContextToEndAfterSuccessfulReveal(t *testing.T) {
	c, owner, _, request, body := consumeFixture(t)
	original := owner.result.Reveal
	var borrowed context.Context
	owner.result.Reveal = func(ctx context.Context, use func(context.Context, session.Token, session.CSRFToken) error) error {
		child, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		borrowed = child
		return original(child, use)
	}
	w := httptest.NewRecorder()
	consumeHandler(t, c).ServeHTTP(w, request(body))
	if borrowed == nil || !errors.Is(borrowed.Err(), context.Canceled) {
		t.Fatal("fixture did not end the borrowed native delivery context on return")
	}
	if w.Code != http.StatusOK || len(w.Result().Cookies()) != 3 {
		t.Fatal("successful native disclosure was rejected because its borrowed child context ended")
	}
}

func TestBreakGlassConsumeRecomputesBothCookieLifetimesAfterNativeReveal(t *testing.T) {
	c, owner, _, request, body := consumeFixture(t)
	now := c.Now()
	c.Now = func() time.Time { return now }
	c.MaximumDuration = 5 * time.Second
	expiry := owner.result.ExpiresAt
	original := owner.result.Reveal
	var borrowed context.Context
	owner.result.Reveal = func(ctx context.Context, use func(context.Context, session.Token, session.CSRFToken) error) error {
		child, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		borrowed = child
		if err := original(child, use); err != nil {
			return err
		}
		// Native disclosure has staged the pair but has not acknowledged it.
		// Advancing the trusted clock avoids sleeps and retains a live parent.
		now = now.Add(2250 * time.Millisecond)
		return nil
	}
	w := httptest.NewRecorder()
	consumeHandler(t, c).ServeHTTP(w, request(body))
	if borrowed == nil || !errors.Is(borrowed.Err(), context.Canceled) {
		t.Fatal("fixture did not end its borrowed child context after native success")
	}
	if w.Code != http.StatusOK {
		t.Fatalf("delayed native success denied: status=%d", w.Code)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 3 {
		t.Fatal("delayed native disclosure did not deliver only the isolated pair and flow deletion")
	}
	wantAge := int(expiry.Sub(now) / time.Second)
	for _, cookie := range cookies[:2] {
		if cookie.MaxAge != wantAge || now.Add(time.Duration(cookie.MaxAge)*time.Second).After(expiry) || cookie.Expires.After(expiry) {
			t.Errorf("relative recovery cookie lifetime exceeded original expiry: name=%s maxAge=%d want=%d", cookie.Name, cookie.MaxAge, wantAge)
		}
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.SameSite != http.SameSiteStrictMode || cookie.Partitioned {
			t.Fatal("delayed delivery weakened the strict isolated cookie profile")
		}
	}
	if cookies[0].Name != breakGlassConsumeCookie || !cookies[0].HttpOnly || cookies[1].Name != breakGlassConsumeCSRFCookie || cookies[1].HttpOnly || cookies[2].Name != breakGlassConsumeFlowCookie || cookies[2].MaxAge != -1 {
		t.Fatal("delayed native result delivered ordinary or partial recovery custody")
	}
	var metadata struct {
		ExpiresAt time.Time `json:"expiresAt"`
	}
	if json.Unmarshal(w.Body.Bytes(), &metadata) != nil || !metadata.ExpiresAt.Equal(expiry) {
		t.Fatal("delayed delivery rewrote the native original absolute expiry")
	}
}

func TestBreakGlassConsumeWithholdsAllOutputWhenExpiryPassesDuringNativeReveal(t *testing.T) {
	for _, remaining := range []time.Duration{-time.Nanosecond, 500 * time.Millisecond} {
		t.Run(remaining.String(), func(t *testing.T) {
			c, owner, _, request, body := consumeFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			expiry := now.Add(2 * time.Second)
			owner.observation.ExpiresAt, owner.result.ExpiresAt = expiry, expiry
			original := owner.result.Reveal
			owner.result.Reveal = func(ctx context.Context, use func(context.Context, session.Token, session.CSRFToken) error) error {
				child, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				if err := original(child, use); err != nil {
					return err
				}
				now = expiry.Add(-remaining)
				return nil
			}
			w := httptest.NewRecorder()
			consumeHandler(t, c).ServeHTTP(w, request(body))
			if w.Code != http.StatusServiceUnavailable || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || strings.Contains(w.Body.String(), "recoverySessionID") || strings.Contains(w.Body.String(), "expiresAt") {
				t.Fatal("expired or sub-second native delivery emitted partial recovery custody")
			}
		})
	}
}

func TestBreakGlassConsumeWithholdsDeliveryWhenParentEndsDuringReveal(t *testing.T) {
	for _, mode := range []string{"parent canceled", "native error"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, _, request, body := consumeFixture(t)
			original := owner.result.Reveal
			r := request(body)
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			r = r.WithContext(ctx)
			owner.result.Reveal = func(ctx context.Context, use func(context.Context, session.Token, session.CSRFToken) error) error {
				child, stop := context.WithTimeout(ctx, time.Second)
				defer stop()
				if err := original(child, use); err != nil {
					return err
				}
				if mode == "parent canceled" {
					cancel()
					return nil
				}
				return errors.New("native delivery failed after callback")
			}
			w := httptest.NewRecorder()
			consumeHandler(t, c).ServeHTTP(w, r)
			if w.Code != http.StatusServiceUnavailable || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), "recoverySessionID") {
				t.Fatal("canceled parent or failed native disclosure delivered a recovery credential")
			}
		})
	}
}

func TestBreakGlassConsumeRejectsUntrustedEnvelopeBeforeNative(t *testing.T) {
	cases := map[string]func(*http.Request){
		"no origin":        func(r *http.Request) { r.Header.Del("Origin"); r.Header.Set("Referer", "https://tenant.example/page") },
		"wrong origin":     func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"duplicate origin": func(r *http.Request) { r.Header.Add("Origin", "https://tenant.example") },
		"wrong tenant":     func(r *http.Request) { r.Host = "other.example"; r.Header.Set("Origin", "https://other.example") },
		"plain HTTP":       func(r *http.Request) { r.TLS = nil },
		"no cookie":        func(r *http.Request) { r.Header.Del("Cookie") },
		"ordinary fallback": func(r *http.Request) {
			r.Header.Set("Cookie", "__Host-identity_flow=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
		},
		"duplicate cookie": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_sso_recovery_flow", Value: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"})
		},
		"authorization": func(r *http.Request) { r.Header.Set("Authorization", "Bearer secret") },
		"idempotency":   func(r *http.Request) { r.Header.Set("Idempotency-Key", "client-selected") },
		"csrf override": func(r *http.Request) { r.Header.Set("X-CSRF-Token", "client-selected") },
		"query":         func(r *http.Request) { r.URL.RawQuery = "commandID=client" },
		"query marker":  func(r *http.Request) { r.URL.ForceQuery = true },
		"path alias":    func(r *http.Request) { r.URL.RawPath = "/v1/sso/break-glass/%63onsume" },
		"trailer":       func(r *http.Request) { r.Trailer = http.Header{"Secret": []string{"value"}} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c, o, a, request, body := consumeFixture(t)
			r := request(body)
			change(r)
			w := httptest.NewRecorder()
			consumeHandler(t, c).ServeHTTP(w, r)
			if w.Code < 400 || o.observed != 0 || o.consumed != 0 || a.calls != 0 || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("untrusted envelope reached native authority or delivered credentials")
			}
		})
	}
}

func TestBreakGlassConsumeClosedBody(t *testing.T) {
	cases := map[string]func(map[string]any){
		"command ID":              func(b map[string]any) { b["commandID"] = "client" },
		"actor":                   func(b map[string]any) { b["recipient"] = "client" },
		"generic intent":          func(b map[string]any) { b["recoveryIntent"] = "other-action" },
		"tenant":                  func(b map[string]any) { b["tenantID"] = "client" },
		"zero version":            func(b map[string]any) { b["policyVersion"] = 0 },
		"overflow version":        func(b map[string]any) { b["policyVersion"] = json.Number("18446744073709551615") },
		"null proof":              func(b map[string]any) { b["capability"] = nil },
		"oversized proof":         func(b map[string]any) { b["capability"] = strings.Repeat("x", 4097) },
		"malformed proof":         func(b map[string]any) { b["capability"] = "not-capability" },
		"invalid flow":            func(b map[string]any) { b["preAuthID"] = "client" },
		"organization whitespace": func(b map[string]any) { b["organizationID"] = "org a" },
		"missing flow":            func(b map[string]any) { delete(b, "preAuthID") },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c, o, a, request, body := consumeFixture(t)
			var b map[string]any
			_ = json.Unmarshal([]byte(body), &b)
			change(b)
			encoded, _ := json.Marshal(b)
			w := httptest.NewRecorder()
			consumeHandler(t, c).ServeHTTP(w, request(string(encoded)))
			if w.Code != 400 || o.observed != 0 || o.consumed != 0 || a.calls != 0 {
				t.Fatal("unsupported body entered native authority")
			}
		})
	}
}

func TestBreakGlassConsumeDenialAndUnknownNeverDisclose(t *testing.T) {
	for _, mode := range []string{"observe forbidden", "observe empty recipient", "observe expired", "rate unavailable", "rate limited", "consume unknown", "consume conflict", "no reveal", "expired result", "extended result", "invalid ID", "reveal fails", "reveal twice", "reveal missing callback", "reveal nil context", "reveal panic", "empty credential", "cancel before delivery"} {
		t.Run(mode, func(t *testing.T) {
			c, o, a, request, body := consumeFixture(t)
			r := request(body)
			want := 503
			switch mode {
			case "observe forbidden":
				o.observeErr = sso.ErrForbidden
				want = 403
			case "observe empty recipient":
				o.observation.Recipient = ""
			case "observe expired":
				o.observation.ExpiresAt = c.Now()
			case "rate unavailable":
				a.err = identityhttp.ErrRateUnavailable
			case "rate limited":
				a.err = identityhttp.ErrRateLimited
				a.retry = 2 * time.Second
				want = 429
			case "consume unknown":
				o.consumeErr = identity.UnknownCommitError{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}
			case "consume conflict":
				o.consumeErr = sso.ErrConflict
				want = 409
			case "no reveal":
				o.result.Reveal = nil
			case "expired result":
				o.result.ExpiresAt = c.Now()
			case "extended result":
				o.result.ExpiresAt = o.observation.ExpiresAt.Add(time.Second)
			case "invalid ID":
				o.result.RecoverySessionID = "invalid"
			case "reveal fails":
				old := o.result.Reveal
				o.result.Reveal = func(ctx context.Context, use func(context.Context, session.Token, session.CSRFToken) error) error {
					_ = old(ctx, use)
					return errors.New("private secret")
				}
			case "reveal twice":
				old := o.result.Reveal
				o.result.Reveal = func(ctx context.Context, use func(context.Context, session.Token, session.CSRFToken) error) error {
					_ = old(ctx, use)
					return old(ctx, use)
				}
			case "reveal missing callback":
				o.result.Reveal = func(context.Context, func(context.Context, session.Token, session.CSRFToken) error) error { return nil }
			case "reveal nil context":
				o.result.Reveal = func(_ context.Context, use func(context.Context, session.Token, session.CSRFToken) error) error {
					return use(nil, session.Token{}, session.CSRFToken{})
				}
			case "reveal panic":
				old := o.result.Reveal
				o.result.Reveal = func(ctx context.Context, use func(context.Context, session.Token, session.CSRFToken) error) error {
					_ = old(ctx, use)
					panic("private secret")
				}
			case "empty credential":
				o.result.Reveal = func(ctx context.Context, use func(context.Context, session.Token, session.CSRFToken) error) error {
					return use(ctx, session.Token{}, session.CSRFToken{})
				}
			case "cancel before delivery":
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				r = r.WithContext(ctx)
				o.after = cancel
			}
			w := httptest.NewRecorder()
			w.Header().Set("Set-Cookie", "stale=secret")
			w.Header().Set("Location", "https://unsafe.example")
			w.Header().Set("X-CSRF-Token", "stale")
			consumeHandler(t, c).ServeHTTP(w, r)
			if w.Code != want || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" || w.Header().Get("X-CSRF-Token") != "" || strings.Contains(w.Body.String(), "AQEBA") || strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "recoverySessionID") || strings.Contains(w.Body.String(), "commandID") {
				t.Fatalf("denied/unknown disclosed custody: status=%d", w.Code)
			}
			if mode != "rate limited" && w.Header().Get("Retry-After") != "" {
				t.Fatal("unavailable outcome invented retry authority")
			}
			if strings.HasPrefix(mode, "observe") && (a.calls != 0 || o.consumed != 0) || strings.HasPrefix(mode, "rate") && o.consumed != 0 {
				t.Fatal("denied stage entered native consume")
			}
		})
	}
}

func TestBreakGlassConsumeRejectsAmbiguousJSONAndBounds(t *testing.T) {
	changes := map[string]func(string) string{
		"duplicate field":    func(body string) string { return strings.TrimSuffix(body, "}") + `,"policyVersion":7}` },
		"case alias":         func(body string) string { return strings.Replace(body, `"policyVersion"`, `"PolicyVersion"`, 1) },
		"trailing value":     func(body string) string { return body + `{}` },
		"null object":        func(string) string { return `null` },
		"array":              func(body string) string { return `[` + body + `]` },
		"unpaired surrogate": func(body string) string { return strings.Replace(body, `"org-a"`, `"\ud800"`, 1) },
		"invalid UTF8":       func(body string) string { return strings.Replace(body, `"org-a"`, "\""+string([]byte{0xff})+"\"", 1) },
		"deep value":         func(body string) string { return strings.Replace(body, `"org-a"`, `[[[["org-a"]]]]`, 1) },
		"oversized envelope": func(body string) string { return strings.Repeat(" ", 8192) + body },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			c, o, rate, request, body := consumeFixture(t)
			w := httptest.NewRecorder()
			consumeHandler(t, c).ServeHTTP(w, request(change(body)))
			want := http.StatusBadRequest
			if name == "oversized envelope" {
				// NetworkResolver rejects the bounded request envelope before
				// feature-level JSON decoding or native authority is entered.
				want = http.StatusForbidden
			}
			if w.Code != want || o.observed != 0 || o.consumed != 0 || rate.calls != 0 || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("ambiguous or unbounded input: status=%d observed=%d consumed=%d admitted=%d", w.Code, o.observed, o.consumed, rate.calls)
			}
		})
	}
}

func TestBreakGlassConsumeRejectsUnsafeConstruction(t *testing.T) {
	changes := map[string]func(*BreakGlassConsumeConfig){
		"ordinary cookie": func(c *BreakGlassConsumeConfig) {
			c.Cookie, _ = session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteStrictMode})
		},
		"lax bearer": func(c *BreakGlassConsumeConfig) {
			c.Cookie, _ = session.NewCookiePolicy(session.CookieConfig{Name: breakGlassConsumeCookie, SameSite: http.SameSiteLaxMode})
		},
		"ordinary CSRF": func(c *BreakGlassConsumeConfig) {
			c.CSRFCookie, _ = session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_csrf", SameSite: http.SameSiteStrictMode})
		},
		"lax CSRF": func(c *BreakGlassConsumeConfig) {
			c.CSRFCookie, _ = session.NewCSRFCookiePolicy(session.CookieConfig{Name: breakGlassConsumeCSRFCookie, SameSite: http.SameSiteLaxMode})
		},
		"nil owner":      func(c *BreakGlassConsumeConfig) { c.Owner = (*consumeTestOwner)(nil) },
		"nil rate":       func(c *BreakGlassConsumeConfig) { c.AdminRate = (*consumeTestRate)(nil) },
		"nil clock":      func(c *BreakGlassConsumeConfig) { c.Now = nil },
		"duration":       func(c *BreakGlassConsumeConfig) { c.MaximumDuration = 6 * time.Second },
		"missing tenant": func(c *BreakGlassConsumeConfig) { c.TenantID = "" },
		"invalid origin": func(c *BreakGlassConsumeConfig) { c.Origin = "http://tenant.example" },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			c, o, rate, _, _ := consumeFixture(t)
			change(&c)
			if h, err := NewBreakGlassConsumeHandler(c); err == nil || h != nil || o.observed != 0 || rate.calls != 0 {
				t.Fatal("unsafe construction or construction-time native work")
			}
		})
	}
}

func TestBreakGlassConsumeRedactionAndProofLifetime(t *testing.T) {
	for _, denied := range []bool{false, true} {
		t.Run(fmt.Sprint(denied), func(t *testing.T) {
			c, o, _, request, body := consumeFixture(t)
			if denied {
				o.observeErr = sso.ErrForbidden
			}
			w := httptest.NewRecorder()
			consumeHandler(t, c).ServeHTTP(w, request(body))
			if err := o.request.Proof.ValidateBounds(1, 4096); err == nil {
				t.Fatal("borrowed proof remained live after handler returned")
			}
			for _, v := range []any{c, o.request, o.result} {
				for _, format := range []string{"%v", "%+v", "%#v"} {
					if text := fmt.Sprintf(format, v); !strings.Contains(text, "redacted") || strings.Contains(text, "cap1.") {
						t.Fatal("diagnostic traversal exposed borrowed custody")
					}
				}
				if _, err := json.Marshal(v); err == nil {
					t.Fatal("implicit secret serialization was allowed")
				}
			}
		})
	}
}

func TestBreakGlassConsumeFeatureOptInAndOwnedWire(t *testing.T) {
	c, o, a, request, body := consumeFixture(t)
	f, err := NewBreakGlassConsumeFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	off, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	off.ServeHTTP(w, request(body))
	if w.Code != 404 || o.observed != 0 || a.calls != 0 {
		t.Fatal("unselected consume became reachable")
	}
	on, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	on.ServeHTTP(w, request(body))
	if w.Code != 200 {
		t.Fatal("selected consume unavailable")
	}
	ops := f.Operations()
	if len(ops) != 1 || ops[0].Record.OperationID != "identity.sso.break-glass.consume" || ops[0].Record.Idempotency != "once" || ops[0].Record.RatePolicy != "rate.admin" || ops[0].Route.CSRF.Mode != identityhttp.CSRFExactOrigin {
		t.Fatal("consume canonical semantics changed")
	}
	_, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(doc.JSON(), &document) != nil {
		t.Fatal("invalid OpenAPI")
	}
	paths := document["paths"].(map[string]any)
	if len(paths) != 1 || paths["/v1/sso/break-glass/consume"] == nil {
		t.Fatal("selected wire advertised unrelated routes")
	}
	operation := paths["/v1/sso/break-glass/consume"].(map[string]any)["post"].(map[string]any)
	schema := operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if schema["additionalProperties"] != false || len(schema["properties"].(map[string]any)) != 4 || len(schema["required"].([]any)) != 4 {
		t.Fatal("OpenAPI does not match closed consume request")
	}
	w = httptest.NewRecorder()
	on.ServeHTTP(w, request(strings.Repeat(" ", 8192)+body))
	if w.Code != http.StatusForbidden || o.observed != 1 || o.consumed != 1 || a.calls != 1 {
		t.Fatal("oversized envelope was not rejected by the trusted resolver before native work")
	}
	responses := operation["responses"].(map[string]any)
	forbiddenDescription := responses["403"].(map[string]any)["description"].(string)
	badInputDescription := responses["400"].(map[string]any)["description"].(string)
	if !strings.Contains(forbiddenDescription, "oversized request envelope") || strings.Contains(badInputDescription, "oversized") {
		t.Fatal("OpenAPI misclassified the observed pre-decode oversized envelope denial")
	}
}

// An expiry inside year 9999 only in its own zone would reach the recovery
// cookies as a five-digit-year HTTP date. It is refused before consumption.
func TestBreakGlassConsumeRefusesAnExpiryOutsideUTCYears(t *testing.T) {
	c, o, a, request, body := consumeFixture(t)
	now := time.Date(9999, 12, 31, 18, 57, 0, 0, time.FixedZone("west", -5*3600))
	c.Now = func() time.Time { return now }
	o.observation.ExpiresAt = now.Add(4 * time.Minute)
	o.result.ExpiresAt = now.Add(4 * time.Minute)
	if o.observation.ExpiresAt.Year() != 9999 || o.observation.ExpiresAt.UTC().Year() != 10000 {
		t.Fatal("fixture expiry does not straddle the UTC year boundary")
	}
	w := httptest.NewRecorder()
	consumeHandler(t, c).ServeHTTP(w, request(body))
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || len(w.Result().Cookies()) != 0 || o.consumed != 0 || a.calls != 0 {
		t.Fatalf("status=%d consumed=%d rate=%d cookies=%q body=%q", w.Code, o.consumed, a.calls, w.Header().Values("Set-Cookie"), w.Body.String())
	}
}
