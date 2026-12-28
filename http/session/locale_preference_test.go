package sessionhttp_test

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

const localePreferenceBody = `{"locale":"fi-FI","noticeVersion":"9007199254740993","expectedVersion":"9007199254740994"}`
const localePreferenceKey = "AAAAAAAAAAAAAAAAAAAAAQ"

type localePreferenceNative struct {
	t        *testing.T
	calls    int
	facts    identityhttp.NetworkFacts
	deadline time.Time
	get      sessionhttp.LocalePreferenceGetInput
	set      sessionhttp.LocalePreferenceSetInput
	result   sessionhttp.LocalePreferenceResult
	err      error
	after    func()
}

func (n *localePreferenceNative) GetLocalePreference(ctx context.Context, facts identityhttp.NetworkFacts, in sessionhttp.LocalePreferenceGetInput) (sessionhttp.LocalePreferenceResult, error) {
	n.record(ctx, facts)
	n.get = in
	return n.result, n.err
}

func (n *localePreferenceNative) SetLocalePreference(ctx context.Context, facts identityhttp.NetworkFacts, in sessionhttp.LocalePreferenceSetInput) (sessionhttp.LocalePreferenceResult, error) {
	n.record(ctx, facts)
	n.set = in
	return n.result, n.err
}

func (n *localePreferenceNative) record(ctx context.Context, facts identityhttp.NetworkFacts) {
	n.t.Helper()
	n.calls++
	n.facts = facts
	n.deadline, _ = ctx.Deadline()
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > time.Second {
		n.t.Error("native call is not bounded")
	}
	if n.after != nil {
		n.after()
	}
}

func localePreferenceToken(octet byte) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(string([]byte{octet}), 32)))
}

func localePreferenceFixture(t *testing.T, method string) (*localePreferenceNative, http.Handler) {
	t.Helper()
	n, operation := localePreferenceOperationFixture(t, method)
	return n, operation.Handler
}

func localePreferenceOperationFixture(t *testing.T, method string) (*localePreferenceNative, identityhttp.OperationDescriptor) {
	t.Helper()
	n := &localePreferenceNative{t: t, result: sessionhttp.LocalePreferenceResult{Locale: "fi-FI", NoticeVersion: 9007199254740993, Version: 9007199254740995}}
	network := identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 1024, MaximumDecodedBytes: 1024, MaximumFields: 8, MaximumDepth: 3}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}}}
	var op identityhttp.OperationDescriptor
	var err error
	if method == http.MethodGet {
		op, err = sessionhttp.NewLocalePreferenceGetOperation(sessionhttp.LocalePreferenceGetConfig{Network: network, OriginalCookieName: "__Host-identity_session", Native: n, MaximumDuration: time.Second})
	} else {
		op, err = sessionhttp.NewLocalePreferenceSetOperation(sessionhttp.LocalePreferenceSetConfig{Network: network, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"}, OriginalCookieName: "__Host-identity_session", Native: n, MaximumDuration: time.Second})
	}
	if err != nil {
		t.Fatal(err)
	}
	return n, op
}

func TestLocalePreferenceWireDescribesSelectedNativeProfileWithoutChangingAuthentication(t *testing.T) {
	for _, tc := range []struct {
		method, operation, scheme string
		headers                   []string
	}{
		{http.MethodGet, "identity.i18n.get", "LocalePreferenceGetCookie", nil},
		{http.MethodPut, "identity.i18n.set", "LocalePreferenceSetCookie", []string{"Origin", "X-CSRF-Token", "Idempotency-Key"}},
	} {
		t.Run(tc.method, func(t *testing.T) {
			native, operation := localePreferenceOperationFixture(t, tc.method)
			var wire struct {
				OperationID string                `json:"operationId"`
				Description string                `json:"description"`
				Security    []map[string][]string `json:"security"`
				Parameters  []struct {
					Name, In string
					Required bool
				} `json:"parameters"`
			}
			if operation.Wire == nil || json.Unmarshal(operation.Wire.Definition, &wire) != nil {
				t.Fatal("selected preference builder omitted valid wire metadata")
			}
			if !strings.Contains(wire.Description, "selected native owner") || !strings.Contains(wire.Description, "original ordinary-session") || strings.Contains(strings.ToLower(wire.Description), "password") {
				t.Fatal("reusable preference transport misrepresents the selected native session profile")
			}
			if wire.OperationID != tc.operation || operation.Route.Method != tc.method || operation.Route.Path != "/v1/i18n/preference" || !reflect.DeepEqual(wire.Security, []map[string][]string{{tc.scheme: {}}}) {
				t.Fatal("description correction changed the selected operation, route or cookie security requirement")
			}
			if len(operation.Wire.SecuritySchemes) != 1 || operation.Wire.SecuritySchemes[0].Name != tc.scheme {
				t.Fatal("description correction changed the original cookie scheme inventory")
			}
			var scheme map[string]string
			if json.Unmarshal(operation.Wire.SecuritySchemes[0].Definition, &scheme) != nil {
				t.Fatal("invalid original cookie security scheme")
			}
			schemeDescription := scheme["description"]
			describesSelectedProfile := strings.Contains(schemeDescription, "selected native authentication profile") && strings.Contains(schemeDescription, "original ordinary-session cookie")
			forbidsAlternateCredentials := strings.Contains(schemeDescription, "No impersonation, account-set credential or Authorization fallback.")
			if !describesSelectedProfile || !forbidsAlternateCredentials || strings.Contains(strings.ToLower(schemeDescription), "password") {
				t.Fatal("cookie scheme misrepresents native profile ownership or alternate-credential denial")
			}
			delete(scheme, "description")
			if !reflect.DeepEqual(scheme, map[string]string{"type": "apiKey", "in": "cookie", "name": "__Host-identity_session"}) || len(wire.Parameters) != len(tc.headers) {
				t.Fatal("description correction changed original cookie custody or required headers")
			}
			for i, header := range tc.headers {
				if wire.Parameters[i].Name != header || wire.Parameters[i].In != "header" || !wire.Parameters[i].Required {
					t.Fatal("description correction changed a required original mutation header")
				}
			}
			wantCSRF := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}
			if tc.method == http.MethodPut {
				wantCSRF = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
			}
			if operation.Route.CSRF != wantCSRF || native.calls != 0 {
				t.Fatal("wire construction changed CSRF policy or called the native owner")
			}
		})
	}
}

func localePreferenceRequest(method string) *http.Request {
	var body io.Reader
	if method == http.MethodPut {
		body = strings.NewReader(localePreferenceBody)
	}
	r := httptest.NewRequest(method, "/v1/i18n/preference", body)
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.7:1234", &tls.ConnectionState{}
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: localePreferenceToken(3)})
	if method == http.MethodPut {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://tenant.example")
		r.Header.Set("X-CSRF-Token", localePreferenceToken(2))
		r.Header.Set("Idempotency-Key", localePreferenceKey)
	}
	return r
}

func serveLocalePreference(t *testing.T, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("preference response changed cookies or lost privacy headers")
	}
	for _, secret := range []string{localePreferenceToken(2), localePreferenceToken(3), localePreferenceKey, "private backend detail"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("response disclosed private input")
		}
	}
	return w
}

func TestLocalePreferencePreservesOriginalCustodyAndExactVersions(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			n, h := localePreferenceFixture(t, method)
			w := serveLocalePreference(t, h, localePreferenceRequest(method))
			if w.Code != 200 || n.calls != 1 || n.facts.TenantID() != "tenant-a" || n.facts.Scheme() != "https" {
				t.Fatalf("status=%d calls=%d", w.Code, n.calls)
			}
			if w.Body.String() != "{\"locale\":\"fi-FI\",\"noticeVersion\":\"9007199254740993\",\"version\":\"9007199254740995\"}\n" {
				t.Fatalf("unexpected projection: %s", w.Body.String())
			}
			if method == http.MethodPut {
				proof, _ := n.set.CSRF.Reveal()
				if n.set.Bearer.Token() != localePreferenceToken(3) || proof != localePreferenceToken(2) || string(n.set.CommandID) != localePreferenceKey || n.set.Locale != "fi-FI" || n.set.NoticeVersion != 9007199254740993 || n.set.ExpectedVersion != 9007199254740994 {
					t.Fatal("mutation intent changed")
				}
				if _, err := json.Marshal(n.set); err == nil {
					t.Fatal("write custody serialized")
				}
				if strings.Contains(fmt.Sprintf("%+v", n.set), localePreferenceKey) {
					t.Fatal("write custody formatted")
				}
			} else {
				if n.get.Bearer.Token() != localePreferenceToken(3) {
					t.Fatal("read custody changed")
				}
				if _, err := json.Marshal(n.get); err == nil {
					t.Fatal("read custody serialized")
				}
			}
		})
	}
}

func TestLocalePreferenceRejectsUnselectedReadInputsBeforeNative(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"query":            func(r *http.Request) { r.URL.RawQuery = "locale=en" },
		"empty-query":      func(r *http.Request) { r.URL.ForceQuery = true },
		"body":             func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader(`{}`)); r.ContentLength = 2 },
		"authorization":    func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"alternate-cookie": func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_impersonation=unused") },
		"csrf":             func(r *http.Request) { r.Header.Set("X-CSRF-Token", localePreferenceToken(2)) },
		"key":              func(r *http.Request) { r.Header.Set("Idempotency-Key", localePreferenceKey) },
	} {
		t.Run(name, func(t *testing.T) {
			n, h := localePreferenceFixture(t, http.MethodGet)
			r := localePreferenceRequest(http.MethodGet)
			change(r)
			w := serveLocalePreference(t, h, r)
			if w.Code < 400 || n.calls != 0 {
				t.Fatalf("status=%d calls=%d", w.Code, n.calls)
			}
		})
	}
}

func TestLocalePreferenceRejectsInvalidWriteBeforeNative(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"cross-origin":     func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"missing-origin":   func(r *http.Request) { r.Header.Del("Origin") },
		"missing-csrf":     func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"missing-key":      func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"noncanonical-key": func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-a-native-command") },
		"duplicate-cookie": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: localePreferenceToken(4)})
		},
		"authorization": func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"query":         func(r *http.Request) { r.URL.RawQuery = "tenantID=other" },
		"caller-subject": func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(strings.Replace(localePreferenceBody, `"locale":`, `"subjectID":"other","locale":`, 1)))
			r.ContentLength = -1
		},
		"duplicate-field": func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(strings.Replace(localePreferenceBody, `"locale":`, `"locale":"en","locale":`, 1)))
			r.ContentLength = -1
		},
		"numeric-version": func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(strings.Replace(localePreferenceBody, `"9007199254740993"`, `9007199254740993`, 1)))
			r.ContentLength = -1
		},
		"version-overflow": func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(strings.Replace(localePreferenceBody, `"9007199254740994"`, `"18446744073709551615"`, 1)))
			r.ContentLength = -1
		},
	} {
		t.Run(name, func(t *testing.T) {
			n, h := localePreferenceFixture(t, http.MethodPut)
			r := localePreferenceRequest(http.MethodPut)
			change(r)
			w := serveLocalePreference(t, h, r)
			if w.Code < 400 || n.calls != 0 {
				t.Fatalf("status=%d calls=%d", w.Code, n.calls)
			}
		})
	}
}

func TestLocalePreferencePreservesDistinctNativeFailureIntent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		code    int
		machine string
	}{
		{"input", sessionhttp.LocalePreferenceInputError{}, 400, "invalid_request"},
		{"absent", sessionhttp.LocalePreferenceNotFoundError{}, 404, "preference_absent"},
		{"denied", sessionhttp.LocalePreferenceDeniedError{}, 403, "denied"},
		{"conflict", sessionhttp.LocalePreferenceConflictError{}, 409, "conflict"},
		{"unavailable", sessionhttp.LocalePreferenceUnavailableError{}, 503, "unavailable"},
		{"unknown", sessionhttp.LocalePreferenceOutcomeUnknownError{}, 503, "outcome_unknown"},
		{"raw-provider", errors.New("private backend detail"), 503, "outcome_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, h := localePreferenceFixture(t, http.MethodPut)
			n.err = tc.err
			w := serveLocalePreference(t, h, localePreferenceRequest(http.MethodPut))
			if w.Code != tc.code || w.Body.String() != "{\"error\":\""+tc.machine+"\"}\n" || n.calls != 1 {
				t.Fatalf("status=%d calls=%d body=%s", w.Code, n.calls, w.Body.String())
			}
		})
	}
}

// Each native category carries a stable, provider-free diagnostic.
func TestLocalePreferenceErrorsCarryStableDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{sessionhttp.LocalePreferenceInputError{}, "identity.http.i18n.invalid_request"},
		{sessionhttp.LocalePreferenceNotFoundError{}, "identity.http.i18n.preference_absent"},
		{sessionhttp.LocalePreferenceDeniedError{}, "identity.http.i18n.denied"},
		{sessionhttp.LocalePreferenceConflictError{}, "identity.http.i18n.conflict"},
		{sessionhttp.LocalePreferenceUnavailableError{}, "identity.http.i18n.unavailable"},
		{sessionhttp.LocalePreferenceOutcomeUnknownError{}, "identity.http.i18n.outcome_unknown"},
		{sessionhttp.LocalePreferenceRateLimitedError{RetryAfter: time.Second}, "identity.http.i18n.rate_limited"},
	} {
		if got := tc.err.Error(); got != tc.want {
			t.Fatalf("%T diagnostic %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestLocalePreferencePreservesEarlierDeadlineAndUncertainMutation(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			n, h := localePreferenceFixture(t, method)
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			deadline, _ := ctx.Deadline()
			n.after = cancel
			w := serveLocalePreference(t, h, localePreferenceRequest(method).WithContext(ctx))
			code := "unavailable"
			if method == http.MethodPut {
				code = "outcome_unknown"
			}
			if w.Code != 503 || w.Body.String() != "{\"error\":\""+code+"\"}\n" || n.calls != 1 || n.deadline.After(deadline) {
				t.Fatalf("cancellation lost call/deadline/outcome: status=%d calls=%d", w.Code, n.calls)
			}
		})
	}
}

func TestLocalePreferenceRejectsMalformedNativeProjection(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		for name, change := range map[string]func(*sessionhttp.LocalePreferenceResult){
			"missing-version": func(r *sessionhttp.LocalePreferenceResult) { r.Version = 0 },
			"missing-notice":  func(r *sessionhttp.LocalePreferenceResult) { r.NoticeVersion = 0 },
			"invalid-locale":  func(r *sessionhttp.LocalePreferenceResult) { r.Locale = "private backend detail" },
		} {
			t.Run(method+"/"+name, func(t *testing.T) {
				n, h := localePreferenceFixture(t, method)
				change(&n.result)
				w := serveLocalePreference(t, h, localePreferenceRequest(method))
				code := "unavailable"
				if method == http.MethodPut {
					code = "outcome_unknown"
				}
				if w.Code != 503 || w.Body.String() != "{\"error\":\""+code+"\"}\n" {
					t.Fatalf("invalid projection status=%d body=%s", w.Code, w.Body.String())
				}
			})
		}
	}
	for name, change := range map[string]func(*sessionhttp.LocalePreferenceResult){
		"wrong-locale":  func(r *sessionhttp.LocalePreferenceResult) { r.Locale = "en" },
		"wrong-notice":  func(r *sessionhttp.LocalePreferenceResult) { r.NoticeVersion++ },
		"wrong-version": func(r *sessionhttp.LocalePreferenceResult) { r.Version++ },
	} {
		t.Run(name, func(t *testing.T) {
			n, h := localePreferenceFixture(t, http.MethodPut)
			change(&n.result)
			w := serveLocalePreference(t, h, localePreferenceRequest(http.MethodPut))
			if w.Code != 503 || w.Body.String() != "{\"error\":\"outcome_unknown\"}\n" {
				t.Fatal("altered committed projection became success")
			}
		})
	}
}

func TestLocalePreferenceRateHintsAndCallerRetryPreserveCommand(t *testing.T) {
	for _, retry := range []time.Duration{0, time.Millisecond, time.Second, 60 * time.Second, 61 * time.Second} {
		t.Run(retry.String(), func(t *testing.T) {
			n, h := localePreferenceFixture(t, http.MethodPut)
			n.err = fmt.Errorf("private backend detail: %w", sessionhttp.LocalePreferenceRateLimitedError{RetryAfter: retry})
			w := serveLocalePreference(t, h, localePreferenceRequest(http.MethodPut))
			if retry == time.Second || retry == time.Minute {
				if w.Code != 429 || w.Header().Get("Retry-After") != fmt.Sprint(int64(retry/time.Second)) {
					t.Fatal("valid shared rate hint lost")
				}
			} else if w.Code != 503 || w.Header().Get("Retry-After") != "" {
				t.Fatal("invalid retry hint projected")
			}
			if n.calls != 1 {
				t.Fatal("handler retried native")
			}
		})
	}
	n, h := localePreferenceFixture(t, http.MethodPut)
	n.err = sessionhttp.LocalePreferenceOutcomeUnknownError{}
	first := serveLocalePreference(t, h, localePreferenceRequest(http.MethodPut))
	original := n.set
	n.err = nil
	r := localePreferenceRequest(http.MethodPut)
	delete(r.Header, "Idempotency-Key")
	r.Header["idempotency-key"] = []string{localePreferenceKey}
	second := serveLocalePreference(t, h, r)
	if first.Code != 503 || second.Code != 200 || n.calls != 2 || n.set.CommandID != original.CommandID || n.set.ExpectedVersion != original.ExpectedVersion || n.set.NoticeVersion != original.NoticeVersion || n.set.Locale != original.Locale {
		t.Fatal("caller retry lost exact original intent")
	}
}

func TestLocalePreferenceCreateOnlyAndFullWidthVersions(t *testing.T) {
	n, h := localePreferenceFixture(t, http.MethodPut)
	r := localePreferenceRequest(http.MethodPut)
	r.Body = io.NopCloser(strings.NewReader(`{"locale":"fi-FI","noticeVersion":"18446744073709551615","expectedVersion":"0"}`))
	r.ContentLength = -1
	n.result.NoticeVersion, n.result.Version = ^uint64(0), 1
	w := serveLocalePreference(t, h, r)
	if w.Code != 200 || n.set.ExpectedVersion != 0 || n.set.NoticeVersion != ^uint64(0) {
		t.Fatal("create-only/full-width notice lost")
	}
	r = localePreferenceRequest(http.MethodPut)
	r.Body = io.NopCloser(strings.NewReader(`{"locale":"fi-FI","noticeVersion":"18446744073709551615","expectedVersion":"18446744073709551614"}`))
	r.ContentLength = -1
	n.result.Version = ^uint64(0)
	w = serveLocalePreference(t, h, r)
	if w.Code != 200 || n.set.ExpectedVersion != ^uint64(0)-1 {
		t.Fatal("full-width predecessor/successor lost")
	}
}

// Both locale routes serve only their exact path and method: another path is
// 404 and another method is 405 naming the one allowed method, and neither
// reaches the native owner.
func TestLocalePreferenceRoutesOnlyTheirExactPathAndMethod(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		other := http.MethodPut
		if method == http.MethodPut {
			other = http.MethodGet
		}
		for _, tc := range []struct {
			name   string
			mutate func(*http.Request)
			status int
			code   string
			allow  string
		}{
			{"other path", func(r *http.Request) { r.URL.Path, r.URL.RawPath = "/v1/i18n/preferences", "" }, 404, "not_found", ""},
			{"escaped path", func(r *http.Request) { r.URL.Path, r.URL.RawPath = "/v1/i18n/preference", "/v1/i18n/pref%65rence" }, 404, "not_found", ""},
			{"other method", func(r *http.Request) { r.Method = other }, 405, "method_not_allowed", method},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				n, h := localePreferenceFixture(t, method)
				r := localePreferenceRequest(method)
				tc.mutate(r)
				w := serveLocalePreference(t, h, r)
				if w.Code != tc.status || w.Body.String() != "{\"error\":\""+tc.code+"\"}\n" || w.Header().Get("Allow") != tc.allow || n.calls != 0 {
					t.Fatalf("status=%d allow=%q calls=%d body=%s", w.Code, w.Header().Get("Allow"), n.calls, w.Body.String())
				}
			})
		}
	}
}
