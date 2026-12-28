package sessionhttp_test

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
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

const archiveHoldBody = `{"userID":"subject-user","expectedVersion":9007199254740993,"reason":"legal_review"}`

type archiveHoldNative struct {
	input             sessionhttp.PrivacyArchiveHoldInput
	held              bool
	calls, admissions int
	actor             identity.UserID
	err               error
	ignoreAdmission   bool
	admissionContext  func(context.Context) context.Context
	change            func(*sessionhttp.PrivacyArchiveHoldResult)
	beforeReturn      func()
}

func (n *archiveHoldNative) ChangePrivacyArchiveHoldWithAdmission(ctx context.Context, input sessionhttp.PrivacyArchiveHoldInput, held bool, admit func(context.Context, identity.UserID) error) (sessionhttp.PrivacyArchiveHoldResult, error) {
	n.calls++
	n.input, n.held = input, held
	bounded := ctx
	if n.admissionContext != nil {
		bounded = n.admissionContext(ctx)
	}
	for range n.admissions {
		if err := admit(bounded, n.actor); err != nil && !n.ignoreAdmission {
			return sessionhttp.PrivacyArchiveHoldResult{}, err
		}
	}
	out := sessionhttp.PrivacyArchiveHoldResult{CommandID: identity.CommandID(auditPolicyID), HoldVersion: input.ExpectedVersion + 1, AuditID: auditPolicyID}
	if n.change != nil {
		n.change(&out)
	}
	if n.beforeReturn != nil {
		n.beforeReturn()
	}
	return out, n.err
}

type archiveHoldRate struct {
	configured bool
	calls      int
	facts      identityhttp.NetworkFacts
	operation  string
	actor      identity.UserID
	retry      time.Duration
	err        error
}

func (r *archiveHoldRate) Configured() bool { return r != nil && r.configured }
func (r *archiveHoldRate) AdmitPrivacyArchiveHold(_ context.Context, facts identityhttp.NetworkFacts, operation string, actor identity.UserID) (time.Duration, error) {
	r.calls++
	r.facts, r.operation, r.actor = facts, operation, actor
	return r.retry, r.err
}

func archiveHoldFixture(t *testing.T) (*archiveHoldNative, *archiveHoldRate, sessionhttp.PrivacyArchiveHoldConfig) {
	t.Helper()
	_, _, base := auditPolicyFixture(t)
	n := &archiveHoldNative{admissions: 1, actor: "authenticated-admin"}
	r := &archiveHoldRate{configured: true}
	c := sessionhttp.PrivacyArchiveHoldConfig{Network: base.Network, TrustedOrigins: base.TrustedOrigins,
		OriginalCookieName: base.OriginalCookieName, MaximumDuration: time.Second, Native: n, Rate: r}
	return n, r, c
}

func archiveHoldOperation(t *testing.T, c sessionhttp.PrivacyArchiveHoldConfig, held bool) identityhttp.OperationDescriptor {
	t.Helper()
	makeOperation := sessionhttp.NewPrivacyArchiveHoldReleaseOperation
	if held {
		makeOperation = sessionhttp.NewPrivacyArchiveHoldPlaceOperation
	}
	op, err := makeOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func archiveHoldRequest(body string, held bool) *http.Request {
	r := auditPolicyRequest(body)
	r.URL.Path = "/v1/privacy-export/hold-release"
	if held {
		r.URL.Path = "/v1/privacy-export/hold-place"
	}
	r.RequestURI = r.URL.RequestURI()
	return r
}

func serveArchiveHold(t *testing.T, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("hold response lost privacy headers or changed cookie custody")
	}
	for _, private := range []string{auditPolicyToken(2), auditPolicyToken(3), auditPolicyKey, "legal_review", "private backend diagnostic"} {
		if strings.Contains(w.Body.String()+w.Header().Get("Location"), private) {
			t.Fatal("hold response disclosed private input")
		}
	}
	return w
}

func TestPrivacyArchiveHoldPreservesExactIntentAndCommittedReceipt(t *testing.T) {
	for _, held := range []bool{true, false} {
		name := "release"
		if held {
			name = "place"
		}
		t.Run(name, func(t *testing.T) {
			n, rate, c := archiveHoldFixture(t)
			op := archiveHoldOperation(t, c, held)
			f, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: []identityhttp.OperationDescriptor{op}})
			if err != nil {
				t.Fatal(err)
			}
			h, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
			if err != nil {
				t.Fatal(err)
			}
			w := serveArchiveHold(t, h, archiveHoldRequest(archiveHoldBody, held))
			if w.Code != 200 || n.calls != 1 || rate.calls != 1 || n.held != held {
				t.Fatalf("hold transition: status=%d native=%d quota=%d", w.Code, n.calls, rate.calls)
			}
			proof, _ := n.input.CSRF.Reveal()
			key, _ := identity.NewIdempotencyKey([]byte(auditPolicyKey))
			wantKey, _ := key.Digest([32]byte{1})
			gotKey, keyErr := n.input.Key.Digest([32]byte{1})
			if n.input.TenantID != "tenant-a" || n.input.UserID != "subject-user" || n.input.Bearer.Token() != auditPolicyToken(3) || proof != auditPolicyToken(2) || keyErr != nil || gotKey != wantKey || n.input.ExpectedVersion != 9007199254740993 || n.input.Reason != "legal_review" {
				t.Fatal("mapped tenant, original custody or exact hold proposal changed")
			}
			operation, path := "identity.privacy-export.hold-release", "/v1/privacy-export/hold-release"
			if held {
				operation, path = "identity.privacy-export.hold-place", "/v1/privacy-export/hold-place"
			}
			if rate.operation != operation || rate.actor != n.actor || !rate.facts.Valid() || rate.facts.TenantID() != "tenant-a" || rate.facts.ClientIP().String() != "198.51.100.7" {
				t.Fatal("quota lost exact operation or native authenticated actor")
			}
			if w.Body.String() != "{\"commandID\":\""+auditPolicyID+"\",\"holdVersion\":9007199254740994,\"auditID\":\""+auditPolicyID+"\"}\n" {
				t.Fatalf("unsafe receipt: %s", w.Body.String())
			}
			var document map[string]any
			if json.Unmarshal(doc.JSON(), &document) != nil {
				t.Fatal("invalid OpenAPI")
			}
			wire := document["paths"].(map[string]any)[path].(map[string]any)["post"].(map[string]any)
			request := wire["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
			if wire["operationId"] != operation || request["additionalProperties"] != false || len(request["properties"].(map[string]any)) != 3 {
				t.Fatal("wire schema disagrees with exact hold intent")
			}
			ops := doc.Operations()
			if len(ops) != 1 || ops[0].Record.OperationID != operation || ops[0].Record.Owners[0] != "identity/reference" || ops[0].Record.RatePolicy != "rate.admin" || ops[0].Record.Idempotency != "keyed" || ops[0].Record.CSRFOrigin.Mode != identityhttp.CSRFSessionState {
				t.Fatal("canonical hold policy changed")
			}
		})
	}
}

func TestPrivacyArchiveHoldRejectsMissingCustodyBeforeNative(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"origin":                  func(r *http.Request) { r.Header.Del("Origin") },
		"csrf":                    func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"cookie":                  func(r *http.Request) { r.Header.Del("Cookie") },
		"key":                     func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"duplicate-key":           func(r *http.Request) { r.Header.Add("Idempotency-Key", auditPolicyKey) },
		"alternate-authorization": func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"query":                   func(r *http.Request) { r.URL.RawQuery = "userID=other" },
		"http":                    func(r *http.Request) { r.TLS = nil },
		"unmapped":                func(r *http.Request) { r.Host = "other.example" },
		"wrong-method":            func(r *http.Request) { r.Method = http.MethodGet },
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := archiveHoldFixture(t)
			op := archiveHoldOperation(t, c, true)
			r := archiveHoldRequest(archiveHoldBody, true)
			change(r)
			if w := serveArchiveHold(t, op.Handler, r); w.Code < 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatal("incomplete custody reached native hold")
			}
		})
	}
}

func TestPrivacyArchiveHoldPlaceAndReleaseComposeTogether(t *testing.T) {
	n, rate, c := archiveHoldFixture(t)
	place := archiveHoldOperation(t, c, true)
	release := archiveHoldOperation(t, c, false)
	f, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: []identityhttp.OperationDescriptor{place, release}})
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal(err)
	}
	for _, held := range []bool{true, false} {
		if w := serveArchiveHold(t, h, archiveHoldRequest(archiveHoldBody, held)); w.Code != 200 || n.held != held {
			t.Fatal("combined selection lost exact hold operation", w.Code)
		}
	}
	if n.calls != 2 || rate.calls != 2 {
		t.Fatal("combined routes did not reach independent native admissions")
	}
}

func TestPrivacyArchiveHoldRejectsNoncanonicalIntent(t *testing.T) {
	for name, body := range map[string]string{
		"empty": `{}`, "null": `null`,
		"unknown":            strings.TrimSuffix(archiveHoldBody, "}") + `,"actorID":"other"}`,
		"duplicate":          strings.TrimSuffix(archiveHoldBody, "}") + `,"reason":"legal_review"}`,
		"missing-user":       strings.Replace(archiveHoldBody, `"userID":"subject-user",`, "", 1),
		"empty-user":         strings.Replace(archiveHoldBody, "subject-user", "", 1),
		"zero-version":       strings.Replace(archiveHoldBody, "9007199254740993", "0", 1),
		"quoted-version":     strings.Replace(archiveHoldBody, "9007199254740993", `"1"`, 1),
		"fraction-version":   strings.Replace(archiveHoldBody, "9007199254740993", "1.0", 1),
		"exponent-version":   strings.Replace(archiveHoldBody, "9007199254740993", "1e3", 1),
		"overflow-successor": strings.Replace(archiveHoldBody, "9007199254740993", "18446744073709551615", 1),
		"overflow-version":   strings.Replace(archiveHoldBody, "9007199254740993", "18446744073709551616", 1),
		"reason-space":       strings.Replace(archiveHoldBody, "legal_review", "legal review", 1),
		"reason-length":      strings.Replace(archiveHoldBody, "legal_review", strings.Repeat("a", 513), 1),
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := archiveHoldFixture(t)
			op := archiveHoldOperation(t, c, true)
			if w := serveArchiveHold(t, op.Handler, archiveHoldRequest(body, true)); w.Code != 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatal("noncanonical intent reached native hold", w.Code)
			}
		})
	}
}

func TestPrivacyArchiveHoldRequiresOneBoundedAdmission(t *testing.T) {
	for _, tc := range []struct {
		name       string
		admissions int
		retry      time.Duration
		err        error
		status     int
		retryAfter string
	}{
		{"missing", 0, 0, nil, 503, ""}, {"duplicate", 2, 0, nil, 503, ""},
		{"quota", 1, time.Second, identityhttp.ErrRateLimited, 429, "1"},
		{"maximum-quota", 1, time.Minute, identityhttp.ErrRateLimited, 429, "60"},
		{"fractional-quota", 1, 1500 * time.Millisecond, identityhttp.ErrRateLimited, 503, ""},
		{"hint-without-error", 1, time.Second, nil, 503, ""},
		{"quota-unavailable", 1, 0, errors.New("private backend diagnostic"), 503, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, c := archiveHoldFixture(t)
			n.admissions, n.ignoreAdmission = tc.admissions, true
			rate.retry, rate.err = tc.retry, tc.err
			op := archiveHoldOperation(t, c, true)
			w := serveArchiveHold(t, op.Handler, archiveHoldRequest(archiveHoldBody, true))
			if w.Code != tc.status || w.Header().Get("Retry-After") != tc.retryAfter || rate.calls > 1 || strings.Contains(w.Body.String(), `"holdVersion"`) {
				t.Fatal("invalid admission produced a receipt", w.Code)
			}
		})
	}
	for name, bounded := range map[string]func(context.Context) context.Context{
		"nil":       func(context.Context) context.Context { return nil },
		"unbounded": func(context.Context) context.Context { return context.Background() },
		"extended": func(context.Context) context.Context {
			c, cancel := context.WithTimeout(context.Background(), time.Hour)
			t.Cleanup(cancel)
			return c
		},
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := archiveHoldFixture(t)
			n.admissionContext, n.ignoreAdmission = bounded, true
			op := archiveHoldOperation(t, c, true)
			if w := serveArchiveHold(t, op.Handler, archiveHoldRequest(archiveHoldBody, true)); w.Code != 503 || rate.calls != 0 {
				t.Fatal("unbounded callback reached quota")
			}
		})
	}
}

func TestPrivacyArchiveHoldWithholdsInvalidReceiptsAndNativeFailures(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.PrivacyArchiveHoldResult){
		"missing-command": func(r *sessionhttp.PrivacyArchiveHoldResult) { r.CommandID = "" },
		"wrong-version":   func(r *sessionhttp.PrivacyArchiveHoldResult) { r.HoldVersion++ },
		"missing-audit":   func(r *sessionhttp.PrivacyArchiveHoldResult) { r.AuditID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			n, _, c := archiveHoldFixture(t)
			n.change = change
			op := archiveHoldOperation(t, c, true)
			if w := serveArchiveHold(t, op.Handler, archiveHoldRequest(archiveHoldBody, true)); w.Code != 503 || w.Body.String() != "{\"error\":\"unavailable\"}\n" {
				t.Fatal("invalid native receipt escaped")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		err    error
		status int
	}{
		{"invalid", session.ErrInvalidInput, 400}, {"denied", identity.ForbiddenError{}, 403},
		{"csrf", session.ErrCSRFDenied, 403}, {"unauthenticated", session.ErrUnauthenticated, 403},
		{"conflict", identity.ConflictError{}, 409}, {"unknown", errors.New("private backend diagnostic"), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, c := archiveHoldFixture(t)
			n.admissions, n.err = 0, tc.err
			op := archiveHoldOperation(t, c, false)
			w := serveArchiveHold(t, op.Handler, archiveHoldRequest(archiveHoldBody, false))
			if w.Code != tc.status || rate.calls != 0 || strings.Contains(w.Body.String(), `"commandID"`) {
				t.Fatal("native failure became receipt or charged quota", w.Code)
			}
		})
	}
}

func TestPrivacyArchiveHoldConfigurationCancellationAndRedaction(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.PrivacyArchiveHoldConfig){
		"native":           func(c *sessionhttp.PrivacyArchiveHoldConfig) { c.Native = nil },
		"typed-nil-native": func(c *sessionhttp.PrivacyArchiveHoldConfig) { c.Native = (*archiveHoldNative)(nil) },
		"rate":             func(c *sessionhttp.PrivacyArchiveHoldConfig) { c.Rate = nil },
		"unconfigured":     func(c *sessionhttp.PrivacyArchiveHoldConfig) { c.Rate = &archiveHoldRate{} },
		"origin":           func(c *sessionhttp.PrivacyArchiveHoldConfig) { c.TrustedOrigins = nil },
		"child-cookie":     func(c *sessionhttp.PrivacyArchiveHoldConfig) { c.OriginalCookieName = "__Host-identity_impersonation" },
		"duration":         func(c *sessionhttp.PrivacyArchiveHoldConfig) { c.MaximumDuration = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := archiveHoldFixture(t)
			change(&c)
			if _, err := sessionhttp.NewPrivacyArchiveHoldPlaceOperation(c); err == nil || n.calls != 0 || rate.calls != 0 {
				t.Fatal("invalid config accepted or performed work")
			}
		})
	}
	n, rate, c := archiveHoldFixture(t)
	op := archiveHoldOperation(t, c, true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if w := serveArchiveHold(t, op.Handler, archiveHoldRequest(archiveHoldBody, true).WithContext(ctx)); w.Code != 503 || n.calls != 0 || rate.calls != 0 {
		t.Fatal("cancelled request reached native")
	}
	n, _, c = archiveHoldFixture(t)
	op = archiveHoldOperation(t, c, true)
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	n.beforeReturn = cancel
	// The owner committed before the request ended: the commit is answered.
	if w := serveArchiveHold(t, op.Handler, archiveHoldRequest(archiveHoldBody, true).WithContext(ctx)); w.Code != 200 || !strings.Contains(w.Body.String(), `"holdVersion"`) {
		t.Fatal("cancelled request hid the committed hold", w.Code)
	}
	in := sessionhttp.PrivacyArchiveHoldInput{Reason: "private backend diagnostic"}
	if data, err := json.Marshal(in); err == nil || len(data) != 0 {
		t.Fatal("input permits JSON export")
	}
	if data, err := in.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("input permits text export")
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", in, &in), "private backend diagnostic") {
		t.Fatal("input permits formatting export")
	}
}
