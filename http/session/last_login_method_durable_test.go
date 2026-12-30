package sessionhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

// This synthetic owner tests HTTP custody and projection only. Reference tests
// separately prove primary authentication, policy and transactional stored CSRF.
type durableMethodOwner struct {
	calls   int
	read    session.LastLoginMethodReadRequest
	change  sessionhttp.DurableLastLoginMethodChangeRequest
	result  session.LastLoginMethodReadResult
	command identity.CommandResult
	err     error
	admit   func(context.Context, func(context.Context, identity.UserID) error) error
}

func (o *durableMethodOwner) admission(ctx context.Context, admit func(context.Context, identity.UserID) error) error {
	if o.admit != nil {
		return o.admit(ctx, admit)
	}
	return admit(ctx, "user-a")
}

func (o *durableMethodOwner) ReadDurableLastLoginMethod(ctx context.Context, req session.LastLoginMethodReadRequest, admit func(context.Context, identity.UserID) error) (session.LastLoginMethodReadResult, error) {
	o.calls++
	o.read = req
	if err := o.admission(ctx, admit); err != nil {
		return session.LastLoginMethodReadResult{}, err
	}
	return o.result, o.err
}

func (o *durableMethodOwner) ChangeDurableLastLoginMethod(ctx context.Context, req sessionhttp.DurableLastLoginMethodChangeRequest, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	o.calls++
	o.change = req
	if err := o.admission(ctx, admit); err != nil {
		return identity.CommandResult{}, err
	}
	return o.command, o.err
}

func durableMethodConfig(t *testing.T) (*fixture, *durableMethodOwner, sessionhttp.DurableLastLoginMethodConfig, string) {
	t.Helper()
	f := newFixture(t, session.CredentialCookie)
	proof, _ := session.NewCSRFToken()
	wire, _ := proof.Reveal()
	command, _ := identity.NewCommandID()
	op, _ := session.LastLoginMethodOptIn.Operation()
	o := &durableMethodOwner{
		result:  session.LastLoginMethodReadResult{Consented: true, Resolution: session.LastLoginMethodResolution{Method: "password", Observed: true}, ValidUntil: f.config.Now().Add(time.Second)},
		command: identity.CommandResult{Binding: identity.CommandBinding{CommandID: command, CorrelationID: "durable-test", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "policy-a", PolicyVersion: 1}, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-a", Feature: &identity.FeatureReceipt{Operation: op}},
	}
	c := sessionhttp.DurableLastLoginMethodConfig{Network: f.config.Network, OriginalCookieName: "__Host-identity_session", TrustedOrigins: []identityhttp.Origin{"https://tenant.example", "https://other.example"}, Native: o, Rate: f.config.Rate, Now: f.config.Now, MaximumDuration: time.Second}
	return f, o, c, wire
}

func durableMethodHandler(t *testing.T, c sessionhttp.DurableLastLoginMethodConfig, suffix string) http.Handler {
	t.Helper()
	f, err := sessionhttp.NewDurableLastLoginMethodFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range f.Operations() {
		if op.Record.OperationID == "identity.session.last-method-durable-"+suffix {
			return op.Handler
		}
	}
	t.Fatal("missing selected durable method operation")
	return nil
}

func durableMethodRequest(f *fixture, proof, suffix string) *http.Request {
	r := request(f, true)
	r.URL.Path = "/v1/session/last-method-durable-" + suffix
	if suffix != "read" {
		r.Method = http.MethodPost
		r.Header.Set("Origin", "https://tenant.example")
		r.Header.Set("X-CSRF-Token", proof)
		r.Header.Set("Idempotency-Key", "durable-method-original-key")
		r.Header.Set("Content-Type", "application/json")
		r.Body = io.NopCloser(strings.NewReader(`{}`))
		r.ContentLength = 2
	}
	r.RequestURI = r.URL.RequestURI()
	return r
}

func durableMethodServe(t *testing.T, f *fixture, proof string, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	r.RequestURI = r.URL.RequestURI()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || strings.Contains(w.Body.String(), f.wire) || strings.Contains(w.Body.String(), proof) {
		t.Fatal("durable method leaked credentials or changed cookie custody")
	}
	return w
}

func TestDurableLastLoginMethodReadAndOptionalCheck(t *testing.T) {
	for _, candidate := range []string{"", "password", "passkey"} {
		t.Run(candidate, func(t *testing.T) {
			f, o, c, proof := durableMethodConfig(t)
			h := durableMethodHandler(t, c, "read")
			if o.calls != 0 {
				t.Fatal("construction called native owner")
			}
			r := durableMethodRequest(f, proof, "read")
			if candidate != "" {
				r.URL.RawQuery = "method=" + candidate
			}
			w := durableMethodServe(t, f, proof, h, r)
			var got map[string]any
			want := map[string]any{"consented": true, "observed": true, "method": "password"}
			if candidate != "" {
				want["matches"] = candidate == "password"
			}
			digestKey, _ := session.NewDigestKey(1, make([]byte, 32))
			cookieDigest, cookieErr := o.read.Credential.Digest(digestKey, "tenant-a")
			original, originalErr := f.observation.Session.Bindings()
			if w.Code != 200 || o.calls != 1 || o.read.TenantID != "tenant-a" || o.read.Credential.Kind() != session.CredentialCookie || o.read.CorrelationID == "" || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("read/check projection failed: status=%d calls=%d body=%s", w.Code, o.calls, w.Body.String())
			}
			if cookieErr != nil || originalErr != nil || cookieDigest != original.Lookup {
				t.Fatal("read replaced original cookie custody")
			}
		})
	}
}

func TestDurableLastLoginMethodPreferencesForwardOriginalCustody(t *testing.T) {
	for suffix, kind := range map[string]session.LastLoginMethodPreferenceKind{"opt-in": session.LastLoginMethodOptIn, "clear": session.LastLoginMethodClear, "withdraw": session.LastLoginMethodWithdraw} {
		t.Run(suffix, func(t *testing.T) {
			f, o, c, proof := durableMethodConfig(t)
			op, _ := kind.Operation()
			o.command.Binding.OperationID = op.OperationID
			o.command.Feature.Operation = op
			w := durableMethodServe(t, f, proof, durableMethodHandler(t, c, suffix), durableMethodRequest(f, proof, suffix))
			gotProof, err := o.change.Proof.Reveal()
			key, _ := identity.NewIdempotencyKey([]byte("durable-method-original-key"))
			gotKey, gotErr := o.change.Key.Digest([32]byte{1})
			wantKey, _ := key.Digest([32]byte{1})
			digestKey, _ := session.NewDigestKey(1, make([]byte, 32))
			cookieDigest, cookieErr := o.change.Source.Credential.Digest(digestKey, "tenant-a")
			original, originalErr := f.observation.Session.Bindings()
			if w.Code != 200 || o.calls != 1 || o.change.Kind != kind || o.change.Source.TenantID != "tenant-a" || o.change.Source.Credential.Kind() != session.CredentialCookie || err != nil || gotProof != proof || gotErr != nil || gotKey != wantKey {
				t.Fatalf("original preference custody lost: status=%d calls=%d", w.Code, o.calls)
			}
			if cookieErr != nil || originalErr != nil || cookieDigest != original.Lookup {
				t.Fatal("preference replaced original cookie custody")
			}
			var got map[string]any
			want := map[string]any{"commandID": string(o.command.Binding.CommandID), "commitOutcome": "committed"}
			if json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("preference returned more than command outcome")
			}
		})
	}
}

func TestDurableLastLoginMethodRejectsUnexpectedEnvelopeBeforeOwner(t *testing.T) {
	for name, alter := range map[string]func(*http.Request){
		"query":                func(r *http.Request) { r.URL.RawQuery = "userID=other" },
		"empty-query":          func(r *http.Request) { r.URL.ForceQuery = true },
		"duplicate-cookie":     func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) },
		"bearer":               func(r *http.Request) { r.Header.Set("Authorization", "Bearer ignored") },
		"api-key":              func(r *http.Request) { r.Header.Set("X-API-Key", "ignored") },
		"missing-cookie":       func(r *http.Request) { r.Header.Del("Cookie") },
		"duplicate-proof":      func(r *http.Request) { r.Header.Add("X-CSRF-Token", r.Header.Get("X-CSRF-Token")) },
		"proof-cookie":         func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "ignored"}) },
		"proof-header-alias":   func(r *http.Request) { r.Header.Set("CSRF_Token", "ignored") },
		"key-header-alias":     func(r *http.Request) { r.Header.Set("IdempotencyKey", "ignored") },
		"cookie-case-alias":    func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__host-identity_session", Value: "ignored"}) },
		"duplicate-key":        func(r *http.Request) { r.Header.Add("Idempotency-Key", r.Header.Get("Idempotency-Key")) },
		"key-cookie":           func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "IdempotencyKey", Value: "ignored"}) },
		"missing-key":          func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"missing-proof":        func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"other-trusted-origin": func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"referer-only": func(r *http.Request) {
			r.Header.Del("Origin")
			r.Header.Set("Referer", "https://tenant.example/account")
		},
		"trailer":        func(r *http.Request) { r.Trailer = http.Header{"X-Extra": {"ignored"}} },
		"trailer-header": func(r *http.Request) { r.Header.Set("Trailer", "X-Extra") },
		"late-trailer":   func(r *http.Request) { r.Body = &m38LabelTrailerBody{Reader: strings.NewReader(`{}`), request: r} },
		"path-alias":     func(r *http.Request) { r.URL.RawPath = "/v1/session/%6cast-method-durable-opt-in" },
	} {
		t.Run(name, func(t *testing.T) {
			f, o, c, proof := durableMethodConfig(t)
			r := durableMethodRequest(f, proof, "opt-in")
			alter(r)
			w := durableMethodServe(t, f, proof, durableMethodHandler(t, c, "opt-in"), r)
			if w.Code < 400 || w.Code >= 500 || o.calls != 0 {
				t.Fatalf("unexpected envelope reached owner: status=%d calls=%d", w.Code, o.calls)
			}
		})
	}
	for _, body := range []string{"", `null`, `[]`, `{"kind":"clear"}`, `{"csrf_token":"ignored"}`, `{"idempotencyKey":"ignored"}`, `{} {}`} {
		t.Run(fmt.Sprintf("body-%q", body), func(t *testing.T) {
			f, o, c, proof := durableMethodConfig(t)
			r := durableMethodRequest(f, proof, "opt-in")
			r.Body = io.NopCloser(strings.NewReader(body))
			r.ContentLength = int64(len(body))
			w := durableMethodServe(t, f, proof, durableMethodHandler(t, c, "opt-in"), r)
			if w.Code != 400 || o.calls != 0 {
				t.Fatalf("body reached owner: status=%d calls=%d", w.Code, o.calls)
			}
		})
	}
}

func TestDurableLastLoginMethodWithholdsInvalidNativeResult(t *testing.T) {
	for name, alter := range map[string]func(*durableMethodOwner, *sessionhttp.DurableLastLoginMethodConfig){
		"expired": func(o *durableMethodOwner, c *sessionhttp.DurableLastLoginMethodConfig) {
			o.result.ValidUntil = c.Now()
		},
		"unconsented-observation": func(o *durableMethodOwner, _ *sessionhttp.DurableLastLoginMethodConfig) { o.result.Consented = false },
		"observed-without-method": func(o *durableMethodOwner, _ *sessionhttp.DurableLastLoginMethodConfig) {
			o.result.Resolution.Method = ""
		},
		"private-error": func(o *durableMethodOwner, _ *sessionhttp.DurableLastLoginMethodConfig) {
			o.err = errors.New("private storage diagnostic")
		},
		"no-admission": func(o *durableMethodOwner, _ *sessionhttp.DurableLastLoginMethodConfig) {
			o.admit = func(context.Context, func(context.Context, identity.UserID) error) error { return nil }
		},
		"double-admission": func(o *durableMethodOwner, _ *sessionhttp.DurableLastLoginMethodConfig) {
			o.admit = func(ctx context.Context, a func(context.Context, identity.UserID) error) error {
				_ = a(ctx, "user-a")
				_ = a(ctx, "user-a")
				return nil
			}
		},
		"unbounded-admission": func(o *durableMethodOwner, _ *sessionhttp.DurableLastLoginMethodConfig) {
			o.admit = func(_ context.Context, a func(context.Context, identity.UserID) error) error {
				_ = a(context.Background(), "user-a")
				return nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, o, c, proof := durableMethodConfig(t)
			alter(o, &c)
			w := durableMethodServe(t, f, proof, durableMethodHandler(t, c, "read"), durableMethodRequest(f, proof, "read"))
			if w.Code != 503 || strings.Contains(w.Body.String(), "password") || strings.Contains(w.Body.String(), "private storage") {
				t.Fatalf("invalid native state exposed: status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestDurableLastLoginMethodReadExpiryIsRecheckedAtResponseCommit(t *testing.T) {
	f, o, c, proof := durableMethodConfig(t)
	calls := 0
	c.Now = func() time.Time {
		calls++
		if calls == 1 {
			return f.config.Now()
		}
		return o.result.ValidUntil
	}
	w := durableMethodServe(t, f, proof, durableMethodHandler(t, c, "read"), durableMethodRequest(f, proof, "read"))
	if w.Code != 503 || strings.Contains(w.Body.String(), "password") || strings.Contains(w.Body.String(), "consented") {
		t.Fatalf("expired original result was delivered: status=%d body=%s", w.Code, w.Body.String())
	}
}

type durableMethodCancelBody struct {
	*strings.Reader
	cancel context.CancelFunc
}

func (b *durableMethodCancelBody) Read(p []byte) (int, error) { b.cancel(); return b.Reader.Read(p) }
func (*durableMethodCancelBody) Close() error                 { return nil }

func TestDurableLastLoginMethodBodyCancellationIsUnavailable(t *testing.T) {
	f, o, c, proof := durableMethodConfig(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := durableMethodRequest(f, proof, "opt-in").WithContext(ctx)
	r.Body = &durableMethodCancelBody{Reader: strings.NewReader(`{}`), cancel: cancel}
	w := durableMethodServe(t, f, proof, durableMethodHandler(t, c, "opt-in"), r)
	if w.Code != 503 || o.calls != 0 {
		t.Fatalf("canceled decode was misclassified: status=%d calls=%d", w.Code, o.calls)
	}
}

func TestDurableLastLoginMethodPreservesNativeDenialAndKeyConflict(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
	}{{"key-conflict", identity.ConflictError{}, 409}, {"stored-proof", session.ErrCSRFDenied, 403}, {"original-session", session.ErrUnauthenticated, 401}} {
		t.Run(tc.name, func(t *testing.T) {
			f, o, c, proof := durableMethodConfig(t)
			o.command = identity.CommandResult{}
			o.err = tc.err
			w := durableMethodServe(t, f, proof, durableMethodHandler(t, c, "opt-in"), durableMethodRequest(f, proof, "opt-in"))
			if w.Code != tc.status || strings.Contains(w.Body.String(), "commandID") {
				t.Fatalf("native denial was altered or exposed metadata: status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestDurableLastLoginMethodDefaultCannotMatchAnObservation(t *testing.T) {
	f, o, c, proof := durableMethodConfig(t)
	o.result.Consented = false
	o.result.Resolution.Observed = false
	r := durableMethodRequest(f, proof, "read")
	r.URL.RawQuery = "method=password"
	w := durableMethodServe(t, f, proof, durableMethodHandler(t, c, "read"), r)
	var got map[string]any
	want := map[string]any{"consented": false, "observed": false, "method": "password", "matches": false}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("display default became an observation: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestDurableLastLoginMethodValidatesExactCommandScope(t *testing.T) {
	for name, alter := range map[string]func(*identity.CommandResult){
		"tenant":          func(r *identity.CommandResult) { r.Binding.TenantID = "other" },
		"user":            func(r *identity.CommandResult) { r.Binding.UserID = "other" },
		"actor":           func(r *identity.CommandResult) { r.Binding.ActorID = "other" },
		"operation":       func(r *identity.CommandResult) { r.Binding.OperationID = "identity.session.last-method-durable-clear" },
		"record":          func(r *identity.CommandResult) { r.Binding.RecordID = "other" },
		"feature":         func(r *identity.CommandResult) { r.Feature = nil },
		"invalid-command": func(r *identity.CommandResult) { r.Binding.CommandID = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			f, o, c, proof := durableMethodConfig(t)
			alter(&o.command)
			w := durableMethodServe(t, f, proof, durableMethodHandler(t, c, "opt-in"), durableMethodRequest(f, proof, "opt-in"))
			// The owner ran and may have committed: unknown, never a bare
			// refusal, and the unbound command is not echoed.
			if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"commitOutcome":"unknown","error":"unavailable"}`+"\n" || o.calls != 1 {
				t.Fatalf("wrong scope exposed metadata or hid a possible commit: status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestDurableLastLoginMethodCommandOutcomesRemainMetadataOnly(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome identity.CommitOutcome
		status  int
		retry   time.Duration
		err     error
	}{
		{"committed", identity.CommitOutcomeCommitted, 200, 0, nil},
		{"committed-delivery-error", identity.CommitOutcomeCommitted, 503, 0, errors.New("private delivery diagnostic")},
		{"conflict", identity.CommitOutcomeConflict, 409, 0, nil},
		{"in-progress", identity.CommitOutcomeInProgress, 409, 2 * time.Second, nil},
		{"not-committed", identity.CommitOutcomeNotCommitted, 503, 0, nil},
		{"unknown", identity.CommitOutcomeUnknown, 503, 0, identity.UnknownCommitError{CommandID: adminStatusCommand}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, o, c, proof := durableMethodConfig(t)
			o.command.Outcome = tc.outcome
			o.command.RetryAfter = tc.retry
			o.err = tc.err
			if tc.outcome != identity.CommitOutcomeCommitted {
				o.command.AuditEventID = ""
			}
			w := durableMethodServe(t, f, proof, durableMethodHandler(t, c, "opt-in"), durableMethodRequest(f, proof, "opt-in"))
			var body map[string]any
			if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["commandID"] != string(o.command.Binding.CommandID) || body["commitOutcome"] == nil || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("outcome altered or leaked: status=%d body=%s", w.Code, w.Body.String())
			}
			if tc.retry > 0 && w.Header().Get("Retry-After") != "2" {
				t.Fatal("in-progress retry delay omitted")
			}
			for field := range body {
				if field != "commandID" && field != "commitOutcome" && field != "error" {
					t.Fatal("outcome leaked native receipt fields")
				}
			}
		})
	}
}

func TestDurableLastLoginMethodReadRejectsExtraInput(t *testing.T) {
	for name, alter := range map[string]func(*http.Request){
		"duplicate-method": func(r *http.Request) { r.URL.RawQuery = "method=password&method=password" },
		"method-alias":     func(r *http.Request) { r.URL.RawQuery = "Method=password" },
		"empty-method":     func(r *http.Request) { r.URL.RawQuery = "method=" },
		"method-bound":     func(r *http.Request) { r.URL.RawQuery = "method=" + strings.Repeat("a", 65) },
		"key":              func(r *http.Request) { r.Header.Set("Idempotency-Key", "read-has-no-key") },
		"proof":            func(r *http.Request) { r.Header.Set("X-CSRF-Token", "read-has-no-proof") },
		"body":             func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader(`{}`)); r.ContentLength = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			f, o, c, proof := durableMethodConfig(t)
			r := durableMethodRequest(f, proof, "read")
			alter(r)
			w := durableMethodServe(t, f, proof, durableMethodHandler(t, c, "read"), r)
			if w.Code != 400 || o.calls != 0 {
				t.Fatalf("read accepted undeclared input: status=%d calls=%d", w.Code, o.calls)
			}
		})
	}
}

func TestDurableLastLoginMethodDocumentValidatesActualWire(t *testing.T) {
	f, o, c, proof := durableMethodConfig(t)
	feature, err := sessionhttp.NewDurableLastLoginMethodFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	h, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		suffix    string
		kind      session.LastLoginMethodPreferenceKind
		candidate string
	}{
		{"read", 0, ""}, {"read", 0, "password"}, {"opt-in", session.LastLoginMethodOptIn, ""}, {"clear", session.LastLoginMethodClear, ""}, {"withdraw", session.LastLoginMethodWithdraw, ""},
	} {
		t.Run(tc.suffix+tc.candidate, func(t *testing.T) {
			if tc.kind != 0 {
				op, _ := tc.kind.Operation()
				o.command.Binding.OperationID = op.OperationID
				o.command.Feature.Operation = op
			}
			r := durableMethodRequest(f, proof, tc.suffix)
			if tc.candidate != "" {
				r.URL.RawQuery = "method=" + tc.candidate
			}
			w := durableMethodServe(t, f, proof, h, r)
			if w.Code != 200 {
				t.Fatalf("documented handler rejected canonical request: %d %s", w.Code, w.Body.String())
			}
			node := parsed.Raw()
			for _, key := range []string{"paths", r.URL.Path, strings.ToLower(r.Method), "responses", "200", "content", "application/json", "schema"} {
				var ok bool
				node, ok = node.Lookup(key)
				if !ok {
					t.Fatal("missing actual response schema")
				}
			}
			instance, err := parse.JSON(t.Context(), bytes.NewReader(w.Body.Bytes()), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
			if err != nil || !report.Valid() {
				t.Fatalf("schema rejected actual response: %v %+v", err, report.Diagnostics())
			}
		})
	}
}

func TestDurableLastLoginMethodSharesIPAndVerifiedSubjectRate(t *testing.T) {
	for _, tc := range []struct {
		name     string
		limit    int
		rotateIP bool
	}{{"ip", 100, false}, {"verified-subject", 300, true}} {
		t.Run(tc.name, func(t *testing.T) {
			f, o, c, proof := durableMethodConfig(t)
			h := durableMethodHandler(t, c, "read")
			for i := 0; i <= tc.limit; i++ {
				r := durableMethodRequest(f, proof, "read")
				if tc.rotateIP {
					r.RemoteAddr = fmt.Sprintf("198.51.%d.%d:1234", i/250, i%250+1)
				}
				w := durableMethodServe(t, f, proof, h, r)
				want := 200
				if i == tc.limit {
					want = 429
				}
				if w.Code != want {
					t.Fatalf("shared %s quota at attempt %d: status=%d", tc.name, i+1, w.Code)
				}
				if i == tc.limit && (w.Header().Get("Retry-After") == "" || strings.Contains(w.Body.String(), "password")) {
					t.Fatal("rate denial omitted retry or exposed private state")
				}
			}
			if o.calls != tc.limit+1 {
				t.Fatal("transport repeated authentication outside native admission")
			}
		})
	}
}

func FuzzDurableLastLoginMethodQuery(f *testing.F) {
	for _, seed := range []string{"", "method=password", "method=oidc.example-idp", "method=pass%77ord", "method=password&method=passkey", "Method=password", "method=", "userID=other", "method=%00", "method=password;userID=other"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, query string) {
		if len(query) > 1024 {
			return
		}
		fixture, owner, config, proof := durableMethodConfig(t)
		r := durableMethodRequest(fixture, proof, "read")
		r.URL.RawQuery = query
		w := durableMethodServe(t, fixture, proof, durableMethodHandler(t, config, "read"), r)
		if owner.calls == 0 {
			if w.Code != http.StatusBadRequest {
				t.Fatalf("unadmitted query returned status %d", w.Code)
			}
			return
		}
		values, err := url.ParseQuery(query)
		valid := err == nil && len(values) == 0 && query == ""
		if err == nil && len(values) == 1 && len(values["method"]) == 1 {
			method := values.Get("method")
			valid = len(method) >= 1 && len(method) <= 64
			for i := range len(method) {
				b := method[i]
				if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || i > 0 && (b == '.' || b == '_' || b == ':' || b == '-')) {
					valid = false
				}
			}
		}
		if !valid || owner.calls != 1 || w.Code != http.StatusOK {
			t.Fatalf("noncanonical query reached native read: status=%d calls=%d", w.Code, owner.calls)
		}
	})
}
