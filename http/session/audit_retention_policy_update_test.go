package sessionhttp_test

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

const auditPolicyBody = `{"expectedPolicyVersion":9007199254740993,"standardDuration":9007199254740993,"protectedDuration":31536000000000001,"reason":"policy_review","effectiveBoundary":"2026-12-04T12:00:00.123456Z"}`
const auditPolicyID = "AAAAAAAAAAAAAAAAAAAAAQ"
const auditPolicyKey = "CaseSensitive_policy.~+-"

func FuzzAuditRetentionPolicyUpdateJSON(f *testing.F) {
	for _, body := range []string{auditPolicyBody, `{}`, `{"reason":"one","reason":"two"}`,
		strings.Replace(auditPolicyBody, "9007199254740993", "18446744073709551615", 1),
		strings.Replace(auditPolicyBody, "9007199254740993", "1e3", 1)} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 4096 {
			return
		}
		native, rate, config := auditPolicyFixture(t)
		op, err := sessionhttp.NewAuditRetentionPolicyUpdateOperation(config)
		if err != nil {
			t.Fatal(err)
		}
		out := serveAuditPolicy(t, op.Handler, auditPolicyRequest(body))
		if out.Code != http.StatusOK {
			if out.Code != http.StatusBadRequest || native.calls != 0 || rate.calls != 0 {
				t.Fatalf("rejected JSON reached admission or returned an unexpected status: %d", out.Code)
			}
			return
		}
		var original map[string]json.RawMessage
		if native.calls != 1 || rate.calls != 1 || json.Unmarshal([]byte(body), &original) != nil || len(original) != 5 {
			t.Fatal("accepted JSON lost its proposal or single-admission boundary")
		}
		for field, value := range map[string]uint64{"expectedPolicyVersion": native.input.ExpectedPolicyVersion,
			"standardDuration": uint64(native.input.StandardDuration), "protectedDuration": uint64(native.input.ProtectedDuration)} {
			if value == 0 || string(original[field]) != strconv.FormatUint(value, 10) {
				t.Fatalf("accepted %s did not retain the exact positive integer", field)
			}
		}
	})
}

func auditPolicyToken(b byte) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(string([]byte{b}), 32)))
}

type auditPolicyNative struct {
	t                 testing.TB
	input             sessionhttp.AuditRetentionPolicyUpdateInput
	calls, admissions int
	actor             identity.UserID
	err               error
	ignoreAdmission   bool
	admissionContext  func(context.Context) context.Context
	change            func(*sessionhttp.AuditRetentionPolicyUpdateResult)
	beforeReturn      func()
}

func (n *auditPolicyNative) UpdateAuditRetentionPolicyWithAdmission(ctx context.Context, input sessionhttp.AuditRetentionPolicyUpdateInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditRetentionPolicyUpdateResult, error) {
	n.t.Helper()
	n.calls++
	n.input = input
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > time.Second {
		n.t.Error("native policy call has no bounded deadline")
	}
	bounded := ctx
	if n.admissionContext != nil {
		bounded = n.admissionContext(ctx)
	}
	for range n.admissions {
		if err := admit(bounded, n.actor); err != nil && !n.ignoreAdmission {
			return sessionhttp.AuditRetentionPolicyUpdateResult{}, err
		}
	}
	out := sessionhttp.AuditRetentionPolicyUpdateResult{PolicyVersion: input.ExpectedPolicyVersion + 1, AuditID: auditPolicyID}
	if n.change != nil {
		n.change(&out)
	}
	if n.beforeReturn != nil {
		n.beforeReturn()
	}
	return out, n.err
}

type auditPolicyRate struct {
	configured bool
	calls      int
	facts      identityhttp.NetworkFacts
	actor      identity.UserID
	retry      time.Duration
	err        error
	during     func()
}

func (r *auditPolicyRate) Configured() bool { return r != nil && r.configured }
func (r *auditPolicyRate) AdmitAuditRetentionPolicyUpdate(_ context.Context, facts identityhttp.NetworkFacts, actor identity.UserID) (time.Duration, error) {
	r.calls++
	r.facts, r.actor = facts, actor
	if r.during != nil {
		r.during()
	}
	return r.retry, r.err
}

func auditPolicyFixture(t testing.TB) (*auditPolicyNative, *auditPolicyRate, sessionhttp.AuditRetentionPolicyUpdateConfig) {
	t.Helper()
	n := &auditPolicyNative{t: t, admissions: 1, actor: "authenticated-admin"}
	r := &auditPolicyRate{configured: true}
	c := sessionhttp.AuditRetentionPolicyUpdateConfig{
		Network:        identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 2048, MaximumDecodedBytes: 2048, MaximumFields: 32, MaximumDepth: 4}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}}},
		TrustedOrigins: []identityhttp.Origin{"https://tenant.example"}, OriginalCookieName: "__Host-identity_session", Native: n, Rate: r, MaximumDuration: time.Second,
	}
	return n, r, c
}

func auditPolicyHandler(t testing.TB, c sessionhttp.AuditRetentionPolicyUpdateConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	op, err := sessionhttp.NewAuditRetentionPolicyUpdateOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	f, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal(err)
	}
	return h, doc
}

func auditPolicyRequest(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/audit-retention/policy/update", strings.NewReader(body))
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.7:1234", &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("X-CSRF-Token", auditPolicyToken(2))
	r.Header.Set("Idempotency-Key", auditPolicyKey)
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: auditPolicyToken(3)})
	return r
}

func serveAuditPolicy(t testing.TB, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Error("policy response lacks privacy headers or changed cookie custody")
	}
	for _, secret := range []string{auditPolicyToken(2), auditPolicyToken(3), auditPolicyKey, "private backend diagnostic", "policy_review"} {
		if strings.Contains(w.Body.String()+w.Header().Get("Location"), secret) {
			t.Error("policy response disclosed private input")
		}
	}
	return w
}

func TestAuditRetentionPolicyUpdatePreservesCanonicalIntentAndCommittedProjection(t *testing.T) {
	n, rate, c := auditPolicyFixture(t)
	h, doc := auditPolicyHandler(t, c)
	w := serveAuditPolicy(t, h, auditPolicyRequest(auditPolicyBody))
	if w.Code != 200 || n.calls != 1 || rate.calls != 1 {
		t.Fatalf("status=%d native=%d quota=%d body=%s", w.Code, n.calls, rate.calls, w.Body.String())
	}
	proof, _ := n.input.CSRF.Reveal()
	key, _ := identity.NewIdempotencyKey([]byte(auditPolicyKey))
	wantKey, _ := key.Digest([32]byte{1})
	gotKey, keyErr := n.input.Key.Digest([32]byte{1})
	if n.input.TenantID != "tenant-a" || n.input.Bearer.Token() != auditPolicyToken(3) || proof != auditPolicyToken(2) || keyErr != nil || gotKey != wantKey {
		t.Fatal("original custody or mapped tenant changed")
	}
	if n.input.ExpectedPolicyVersion != 9007199254740993 || n.input.StandardDuration != 9007199254740993 || n.input.ProtectedDuration != 31536000000000001 || n.input.Reason != "policy_review" || n.input.EffectiveBoundary.Format(time.RFC3339Nano) != "2026-12-04T12:00:00.123456Z" {
		t.Fatal("exact native proposal was rounded or normalized")
	}
	if rate.actor != n.actor || !rate.facts.Valid() || rate.facts.TenantID() != "tenant-a" || rate.facts.ClientIP().String() != "198.51.100.7" {
		t.Fatal("quota lost native actor or mapped network")
	}
	if w.Body.String() != "{\"policyVersion\":9007199254740994,\"auditID\":\""+auditPolicyID+"\"}\n" {
		t.Fatalf("unsafe success projection: %s", w.Body.String())
	}
	ops := doc.Operations()
	if len(ops) != 1 || ops[0].Record.OperationID != "identity.audit-retention.policy.update" || ops[0].Record.Owners[0] != "identity/reference" || ops[0].Record.RatePolicy != "rate.admin" || ops[0].Record.Idempotency != "keyed" || ops[0].Record.CSRFOrigin.Mode != identityhttp.CSRFSessionState {
		t.Fatal("descriptor changed canonical policy")
	}
	var document map[string]any
	if json.Unmarshal(doc.JSON(), &document) != nil {
		t.Fatal("invalid OpenAPI")
	}
	paths := document["paths"].(map[string]any)
	operation := paths["/v1/audit-retention/policy/update"].(map[string]any)["post"].(map[string]any)
	request := operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	properties := request["properties"].(map[string]any)
	if operation["operationId"] != "identity.audit-retention.policy.update" || request["additionalProperties"] != false || len(properties) != 5 || properties["standardDuration"].(map[string]any)["type"] != "integer" || properties["protectedDuration"].(map[string]any)["type"] != "integer" {
		t.Fatal("wire schema disagrees with strict nanosecond proposal")
	}
}

func TestAuditRetentionPolicyUpdateRejectsAlternateCustodyBeforeNative(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"missing-origin":          func(r *http.Request) { r.Header.Del("Origin"); r.Header.Set("Referer", "https://tenant.example/") },
		"foreign-origin":          func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example") },
		"duplicate-origin":        func(r *http.Request) { r.Header.Add("Origin", "https://tenant.example") },
		"missing-csrf":            func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"duplicate-csrf":          func(r *http.Request) { r.Header.Add("X-CSRF-Token", auditPolicyToken(2)) },
		"csrf-header-alias":       func(r *http.Request) { r.Header.Set("CSRFToken", auditPolicyToken(2)) },
		"csrf-cookie-alternative": func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "csrf_token", Value: auditPolicyToken(2)}) },
		"missing-cookie":          func(r *http.Request) { r.Header.Del("Cookie") },
		"duplicate-cookie": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: auditPolicyToken(3)})
		},
		"authorization":       func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+auditPolicyToken(3)) },
		"proxy-authorization": func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Bearer other") },
		"api-key":             func(r *http.Request) { r.Header.Set("X-API-Key", "alternate") },
		"missing-key":         func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"duplicate-key":       func(r *http.Request) { r.Header.Add("Idempotency-Key", auditPolicyKey) },
		"key-alias":           func(r *http.Request) { r.Header.Set("IdempotencyKey", auditPolicyKey) },
		"query":               func(r *http.Request) { r.URL.RawQuery = "actorID=other" },
		"empty-query":         func(r *http.Request) { r.URL.ForceQuery = true },
		"trailer":             func(r *http.Request) { r.Trailer = http.Header{"X-CSRF-Token": []string{auditPolicyToken(2)}} },
		"http":                func(r *http.Request) { r.TLS = nil },
		"unmapped":            func(r *http.Request) { r.Host = "other.example" },
		"escaped-path":        func(r *http.Request) { r.URL.RawPath = "/v1/audit-retention/policy/%75pdate" },
		"get":                 func(r *http.Request) { r.Method = http.MethodGet },
		"form":                func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") },
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := auditPolicyFixture(t)
			h, _ := auditPolicyHandler(t, c)
			r := auditPolicyRequest(auditPolicyBody)
			change(r)
			if w := serveAuditPolicy(t, h, r); w.Code < 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatalf("alternate input reached native: %d", w.Code)
			}
		})
	}
}

func TestAuditRetentionPolicyUpdateRejectsNoncanonicalProposalBeforeNative(t *testing.T) {
	for name, body := range map[string]string{
		"null": `null`, "empty": `{}`,
		"unknown":                 strings.TrimSuffix(auditPolicyBody, "}") + `,"actorID":"other"}`,
		"duplicate":               strings.TrimSuffix(auditPolicyBody, "}") + `,"reason":"policy_review"}`,
		"case-alias":              strings.Replace(auditPolicyBody, "standardDuration", "StandardDuration", 1),
		"null-duration":           strings.Replace(auditPolicyBody, `"standardDuration":9007199254740993`, `"standardDuration":null`, 1),
		"string-duration":         strings.Replace(auditPolicyBody, `"standardDuration":9007199254740993`, `"standardDuration":"9007199254740993"`, 1),
		"zero-duration":           strings.Replace(auditPolicyBody, `"standardDuration":9007199254740993`, `"standardDuration":0`, 1),
		"negative-duration":       strings.Replace(auditPolicyBody, `"standardDuration":9007199254740993`, `"standardDuration":-1`, 1),
		"fractional-duration":     strings.Replace(auditPolicyBody, `"standardDuration":9007199254740993`, `"standardDuration":9007199254740993.0`, 1),
		"exponent-duration":       strings.Replace(auditPolicyBody, `"standardDuration":9007199254740993`, `"standardDuration":1e9`, 1),
		"duration-overflow":       strings.Replace(auditPolicyBody, `"protectedDuration":31536000000000001`, `"protectedDuration":9223372036854775808`, 1),
		"zero-version":            strings.Replace(auditPolicyBody, `"expectedPolicyVersion":9007199254740993`, `"expectedPolicyVersion":0`, 1),
		"overflow-successor":      strings.Replace(auditPolicyBody, `"expectedPolicyVersion":9007199254740993`, `"expectedPolicyVersion":18446744073709551615`, 1),
		"version-overflow":        strings.Replace(auditPolicyBody, `"expectedPolicyVersion":9007199254740993`, `"expectedPolicyVersion":18446744073709551616`, 1),
		"fractional-version":      strings.Replace(auditPolicyBody, `"expectedPolicyVersion":9007199254740993`, `"expectedPolicyVersion":1.0`, 1),
		"reason-overflow":         strings.Replace(auditPolicyBody, "policy_review", strings.Repeat("a", 513), 1),
		"reason-whitespace":       strings.Replace(auditPolicyBody, "policy_review", "policy reason", 1),
		"reason-control":          strings.Replace(auditPolicyBody, "policy_review", `policy\nreason`, 1),
		"missing-reason":          strings.Replace(auditPolicyBody, `,"reason":"policy_review"`, "", 1),
		"body-csrf":               strings.TrimSuffix(auditPolicyBody, "}") + `,"csrf_token":"alternate"}`,
		"boundary-offset":         strings.Replace(auditPolicyBody, ".123456Z", ".123456+00:00", 1),
		"boundary-lossy":          strings.Replace(auditPolicyBody, ".123456Z", ".1234560001Z", 1),
		"boundary-submicrosecond": strings.Replace(auditPolicyBody, ".123456Z", ".123456001Z", 1),
		"boundary-comma":          strings.Replace(auditPolicyBody, ".123456Z", ",123456Z", 1),
		"boundary-zero":           strings.Replace(auditPolicyBody, "2026-12-04T12:00:00.123456Z", "0001-01-01T00:00:00Z", 1),
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := auditPolicyFixture(t)
			h, _ := auditPolicyHandler(t, c)
			if w := serveAuditPolicy(t, h, auditPolicyRequest(body)); w.Code != 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatalf("noncanonical intent reached native: status=%d", w.Code)
			}
		})
	}
}

func TestAuditRetentionPolicyUpdateRequiresOneBoundedNativeAdmission(t *testing.T) {
	for _, tc := range []struct {
		name       string
		admissions int
		actor      identity.UserID
		retry      time.Duration
		err        error
		status     int
		header     string
	}{
		{"missing", 0, "admin", 0, nil, 503, ""}, {"duplicate", 2, "admin", 0, nil, 503, ""}, {"empty-actor", 1, "", 0, nil, 503, ""},
		{"minimum-quota", 1, "admin", time.Second, identityhttp.ErrRateLimited, 429, "1"}, {"maximum-quota", 1, "admin", time.Minute, identityhttp.ErrRateLimited, 429, "60"},
		{"fractional-quota", 1, "admin", 1500 * time.Millisecond, identityhttp.ErrRateLimited, 503, ""}, {"missing-quota", 1, "admin", 0, identityhttp.ErrRateLimited, 503, ""},
		{"excess-quota", 1, "admin", 61 * time.Second, identityhttp.ErrRateLimited, 503, ""}, {"hint-without-error", 1, "admin", time.Second, nil, 503, ""},
		{"quota-unavailable", 1, "admin", 0, errors.New("private backend diagnostic"), 503, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, c := auditPolicyFixture(t)
			n.admissions, n.actor, n.ignoreAdmission = tc.admissions, tc.actor, true
			rate.retry, rate.err = tc.retry, tc.err
			h, _ := auditPolicyHandler(t, c)
			w := serveAuditPolicy(t, h, auditPolicyRequest(auditPolicyBody))
			if w.Code != tc.status || w.Header().Get("Retry-After") != tc.header || rate.calls > 1 || strings.Contains(w.Body.String(), `"policyVersion"`) || strings.Contains(w.Body.String(), `"auditID"`) {
				t.Fatalf("invalid admission produced metadata: %d %s", w.Code, w.Body.String())
			}
		})
	}
	for name, bounded := range map[string]func(context.Context) context.Context{
		"nil-context":       func(context.Context) context.Context { return nil },
		"unbounded-context": func(context.Context) context.Context { return context.Background() },
		"expired-context": func(context.Context) context.Context {
			ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			cancel()
			return ctx
		},
		"extended-context": func(context.Context) context.Context {
			ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
			t.Cleanup(cancel)
			return ctx
		},
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := auditPolicyFixture(t)
			n.admissionContext, n.ignoreAdmission = bounded, true
			h, _ := auditPolicyHandler(t, c)
			if w := serveAuditPolicy(t, h, auditPolicyRequest(auditPolicyBody)); w.Code != 503 || rate.calls != 0 {
				t.Fatal("unbounded admission reached quota")
			}
		})
	}
}

func TestAuditRetentionPolicyUpdateWithholdsInvalidResultAndTypedFailures(t *testing.T) {
	t.Run("native-invalid-proposal-before-admission", func(t *testing.T) {
		n, rate, c := auditPolicyFixture(t)
		n.admissions, n.err = 0, session.ErrInvalidInput
		h, _ := auditPolicyHandler(t, c)
		w := serveAuditPolicy(t, h, auditPolicyRequest(auditPolicyBody))
		if w.Code != http.StatusBadRequest || rate.calls != 0 || w.Body.String() != "{\"error\":\"invalid_request\"}\n" {
			t.Fatal("native-invalid proposal was not classified as invalid without a quota debit", w.Code)
		}
	})
	t.Run("native-denial-before-admission", func(t *testing.T) {
		n, rate, c := auditPolicyFixture(t)
		n.admissions, n.err = 0, identity.ForbiddenError{}
		h, _ := auditPolicyHandler(t, c)
		w := serveAuditPolicy(t, h, auditPolicyRequest(auditPolicyBody))
		if w.Code != 403 || rate.calls != 0 || w.Body.String() != "{\"error\":\"denied\"}\n" {
			t.Fatal("native authorization denial was charged or disclosed a result")
		}
	})
	for name, change := range map[string]func(*sessionhttp.AuditRetentionPolicyUpdateResult){
		"zero-version":    func(r *sessionhttp.AuditRetentionPolicyUpdateResult) { r.PolicyVersion = 0 },
		"wrong-successor": func(r *sessionhttp.AuditRetentionPolicyUpdateResult) { r.PolicyVersion++ },
		"missing-audit":   func(r *sessionhttp.AuditRetentionPolicyUpdateResult) { r.AuditID = "" },
		"unsafe-audit":    func(r *sessionhttp.AuditRetentionPolicyUpdateResult) { r.AuditID = "private backend diagnostic" },
		"zero-audit":      func(r *sessionhttp.AuditRetentionPolicyUpdateResult) { r.AuditID = strings.Repeat("0", 32) },
	} {
		t.Run(name, func(t *testing.T) {
			n, _, c := auditPolicyFixture(t)
			n.change = change
			h, _ := auditPolicyHandler(t, c)
			if w := serveAuditPolicy(t, h, auditPolicyRequest(auditPolicyBody)); w.Code != 503 || w.Body.String() != "{\"error\":\"unavailable\"}\n" {
				t.Fatalf("malformed result escaped: %d %s", w.Code, w.Body.String())
			}
		})
	}
	for _, tc := range []struct {
		name   string
		err    error
		status int
	}{
		{"invalid", identity.InvalidInputError{Field: "private backend diagnostic"}, 400}, {"forbidden", identity.ForbiddenError{}, 403},
		{"csrf", session.ErrCSRFDenied, 403}, {"unauthenticated", session.ErrUnauthenticated, 403}, {"conflict", identity.ConflictError{}, 409},
		{"not-committed", identity.NotCommittedError{}, 409}, {"in-progress", identity.InProgressError{}, 409}, {"unknown", errors.New("private backend diagnostic"), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, _, c := auditPolicyFixture(t)
			n.err = tc.err
			h, _ := auditPolicyHandler(t, c)
			w := serveAuditPolicy(t, h, auditPolicyRequest(auditPolicyBody))
			if w.Code != tc.status || strings.Contains(w.Body.String(), `"policyVersion"`) || strings.Contains(w.Body.String(), `"auditID"`) {
				t.Fatal("native failure became success or exposed metadata", w.Code)
			}
		})
	}
}

func TestAuditRetentionPolicyUpdateConfigurationCancellationAndRedaction(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.AuditRetentionPolicyUpdateConfig){
		"missing-native": func(c *sessionhttp.AuditRetentionPolicyUpdateConfig) { c.Native = nil }, "typed-nil-native": func(c *sessionhttp.AuditRetentionPolicyUpdateConfig) { c.Native = (*auditPolicyNative)(nil) },
		"missing-rate": func(c *sessionhttp.AuditRetentionPolicyUpdateConfig) { c.Rate = nil }, "typed-nil-rate": func(c *sessionhttp.AuditRetentionPolicyUpdateConfig) { c.Rate = (*auditPolicyRate)(nil) },
		"unconfigured-rate": func(c *sessionhttp.AuditRetentionPolicyUpdateConfig) { c.Rate = &auditPolicyRate{} }, "missing-origin": func(c *sessionhttp.AuditRetentionPolicyUpdateConfig) { c.TrustedOrigins = nil },
		"ordinary-cookie": func(c *sessionhttp.AuditRetentionPolicyUpdateConfig) { c.OriginalCookieName = "session" }, "child-cookie": func(c *sessionhttp.AuditRetentionPolicyUpdateConfig) {
			c.OriginalCookieName = "__Host-identity_impersonation"
		},
		"short-duration": func(c *sessionhttp.AuditRetentionPolicyUpdateConfig) { c.MaximumDuration = 0 }, "long-duration": func(c *sessionhttp.AuditRetentionPolicyUpdateConfig) { c.MaximumDuration = 31 * time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := auditPolicyFixture(t)
			change(&c)
			if _, err := sessionhttp.NewAuditRetentionPolicyUpdateOperation(c); err == nil || n.calls != 0 || rate.calls != 0 {
				t.Fatal("invalid configuration admitted or performed native work")
			}
		})
	}
	n, rate, c := auditPolicyFixture(t)
	h, _ := auditPolicyHandler(t, c)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if w := serveAuditPolicy(t, h, auditPolicyRequest(auditPolicyBody).WithContext(ctx)); w.Code != 503 || n.calls != 0 || rate.calls != 0 {
		t.Fatal("cancelled request reached native")
	}
	n, _, c = auditPolicyFixture(t)
	h, _ = auditPolicyHandler(t, c)
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	n.beforeReturn = cancel
	// The owner committed before the request ended: the commit is answered.
	if w := serveAuditPolicy(t, h, auditPolicyRequest(auditPolicyBody).WithContext(ctx)); w.Code != 200 || !strings.Contains(w.Body.String(), `"policyVersion"`) {
		t.Fatal("post-admission cancellation hid the committed policy", w.Code)
	}
	key, _ := identity.NewIdempotencyKey([]byte(auditPolicyKey))
	in := sessionhttp.AuditRetentionPolicyUpdateInput{Key: key, Reason: "private backend diagnostic"}
	if data, err := json.Marshal(in); err == nil || len(data) != 0 {
		t.Fatal("input permits JSON credential export")
	}
	if data, err := in.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("input permits text credential export")
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", in, &in), "private backend diagnostic") || strings.Contains(fmt.Sprint(in), auditPolicyKey) {
		t.Fatal("input permits formatting credential export")
	}
}
