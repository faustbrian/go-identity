package sessionhttp_test

import (
	"context"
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
	"unicode"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// This external transport fixture proves exact forwarding and response
// projection, not primary-session authentication or stored-CSRF validation.
// The real native-owner tests must prove those fences and fresh proof delivery.
type m38LabelOwner struct {
	calls  int
	input  sessionhttp.CookieLabelUpdateRequest
	result session.CookieUpdateResult
	err    error
}

func (p *m38LabelOwner) UpdateCookieLabel(ctx context.Context, input sessionhttp.CookieLabelUpdateRequest, admit func(context.Context, identity.UserID) error) (session.CookieUpdateResult, error) {
	p.calls++
	p.input = input
	if _, bounded := ctx.Deadline(); !bounded {
		return session.CookieUpdateResult{}, identityhttp.ErrUnavailable
	}
	if err := admit(ctx, "user-a"); err != nil {
		return session.CookieUpdateResult{}, err
	}
	return p.result, p.err
}

func m38LabelConfig(t *testing.T) (*fixture, *m38LabelOwner, sessionhttp.CookieLabelUpdateConfig, string) {
	t.Helper()
	f := newFixture(t, session.CredentialCookie)
	proof, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	proofWire, err := proof.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	// Historical success deliberately has no Session, Device or ephemeral proof.
	p := &m38LabelOwner{result: session.CookieUpdateResult{UpdateResult: session.UpdateResult{
		CommandID: command, CommitOutcome: identity.CommitOutcomeCommitted, Replayed: true,
		Recovery: identity.RecoveryQuery{CommandID: command, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: "identity.session.update", RecordID: "session-a"},
	}}}
	c := sessionhttp.CookieLabelUpdateConfig{Network: f.config.Network, OriginalCookieName: "__Host-identity_session",
		TrustedOrigins: []identityhttp.Origin{"https://tenant.example", "https://other.example"},
		Native:         p, Rate: f.config.Rate, Now: f.config.Now, MaximumDuration: time.Second}
	return f, p, c, proofWire
}

func m38LabelHandler(t *testing.T, c sessionhttp.CookieLabelUpdateConfig) http.Handler {
	t.Helper()
	op, err := sessionhttp.NewCookieLabelUpdateOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	return op.Handler
}

func m38LabelRequest(f *fixture, proof, body string) *http.Request {
	r := request(f, true)
	r.Method, r.URL.Path = http.MethodPost, "/v1/session/update"
	r.RequestURI = r.URL.RequestURI()
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("X-CSRF-Token", proof)
	r.Header.Set("Idempotency-Key", "label-update-original-command")
	r.Header.Set("Content-Type", "application/json")
	r.Body = io.NopCloser(strings.NewReader(body))
	r.ContentLength = int64(len(body))
	return r
}

func m38LabelServe(t *testing.T, f *fixture, proof string, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("label update changed cookie custody or response privacy")
	}
	if strings.Contains(w.Body.String(), f.wire) || strings.Contains(w.Body.String(), proof) || w.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("label update disclosed original credentials")
	}
	return w
}

func TestM38CookieLabelUpdateForwardsExactOriginalCookieProofAndKey(t *testing.T) {
	for _, tc := range []struct {
		name, body, label, key string
	}{
		{"label", `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"<browser>"}`, "<browser>", "label-update-original-command"},
		{"empty-clears", `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":""}`, "", strings.Repeat("a", 16)},
		{"omitted-clears", `{"sessionID":"session-a","expectedVersion":1}`, "", strings.Repeat("a", 128)},
		{"utf8-byte-bound", fmt.Sprintf(`{"sessionID":"session-a","expectedVersion":1,"deviceLabel":%q}`, strings.Repeat("é", 64)), strings.Repeat("é", 64), "Ab09!#$%&'*+-.^_`|~"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p, c, proof := m38LabelConfig(t)
			h := m38LabelHandler(t, c)
			if p.calls != 0 {
				t.Fatal("construction performed native work")
			}
			r := m38LabelRequest(f, proof, tc.body)
			r.Header.Set("Idempotency-Key", tc.key)
			w := m38LabelServe(t, f, proof, h, r)
			if w.Code != http.StatusOK || p.calls != 1 || p.input.TenantID != "tenant-a" || p.input.SessionID != "session-a" || p.input.ExpectedVersion != 1 || p.input.DeviceLabel != tc.label || p.input.Credential.Kind() != session.CredentialCookie {
				t.Fatalf("exact bounded input did not reach native owner: status=%d calls=%d", w.Code, p.calls)
			}
			key, err := session.NewDigestKey(1, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			gotCookie, cookieErr := p.input.Credential.Digest(key, "tenant-a")
			original, originalErr := f.observation.Session.Bindings()
			gotProof, proofErr := p.input.Proof.Reveal()
			wantKey, keyErr := identity.NewIdempotencyKey([]byte(tc.key))
			gotDigest, gotDigestErr := p.input.IdempotencyKey.Digest([32]byte{1})
			wantDigest, wantDigestErr := wantKey.Digest([32]byte{1})
			if cookieErr != nil || originalErr != nil || gotCookie != original.Lookup || proofErr != nil || gotProof != proof || keyErr != nil || gotDigestErr != nil || wantDigestErr != nil || gotDigest != wantDigest {
				t.Fatal("transport normalized or replaced original credential custody")
			}
		})
	}
}

func TestM38CookieLabelUpdateRejectsNoncanonicalBodyBeforeNative(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"empty", ""}, {"empty-object", `{}`}, {"array", `[]`},
		{"missing-id", `{"expectedVersion":1}`}, {"missing-version", `{"sessionID":"session-a"}`},
		{"zero-version", `{"sessionID":"session-a","expectedVersion":0}`},
		{"negative-version", `{"sessionID":"session-a","expectedVersion":-1}`},
		{"fractional-version", `{"sessionID":"session-a","expectedVersion":1.5}`},
		{"string-version", `{"sessionID":"session-a","expectedVersion":"1"}`},
		{"null-version", `{"sessionID":"session-a","expectedVersion":null}`},
		{"overflow-version", `{"sessionID":"session-a","expectedVersion":18446744073709551616}`},
		{"empty-id", `{"sessionID":"","expectedVersion":1}`},
		{"id-bound", fmt.Sprintf(`{"sessionID":%q,"expectedVersion":1}`, strings.Repeat("a", 129))},
		{"id-space", `{"sessionID":"session a","expectedVersion":1}`},
		{"null-label", `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":null}`},
		{"label-bound", fmt.Sprintf(`{"sessionID":"session-a","expectedVersion":1,"deviceLabel":%q}`, strings.Repeat("é", 65))},
		{"label-control", `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"bad\nlabel"}`},
		{"label-unicode-control", `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"bad\u0085label"}`},
		{"label-invalid-utf8", "{\"sessionID\":\"session-a\",\"expectedVersion\":1,\"deviceLabel\":\"\xff\"}"},
		{"label-unpaired-surrogate", `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"\ud800"}`},
		{"duplicate-id", `{"sessionID":"session-a","sessionID":"session-a","expectedVersion":1}`},
		{"duplicate-version", `{"sessionID":"session-a","expectedVersion":1,"expectedVersion":1}`},
		{"duplicate-label", `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"a","deviceLabel":"a"}`},
		{"case-alias", `{"sessionID":"session-a","SessionID":"session-a","expectedVersion":1}`},
		{"wrong-case", `{"SessionID":"session-a","expectedVersion":1}`},
		{"trailing-value", `{"sessionID":"session-a","expectedVersion":1}{}`},
		{"body-bound", `{"sessionID":"session-a","expectedVersion":1}` + strings.Repeat(" ", 1024)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p, c, proof := m38LabelConfig(t)
			w := m38LabelServe(t, f, proof, m38LabelHandler(t, c), m38LabelRequest(f, proof, tc.body))
			if w.Code != http.StatusBadRequest || p.calls != 0 {
				t.Fatalf("invalid body reached native owner: status=%d calls=%d", w.Code, p.calls)
			}
		})
	}
	for _, field := range []string{"unknown", "IdempotencyKey", "idempotency_key", "csrf_token", "tenantID", "userID", "actorID", "credential", "authentication", "remember", "lastActivityAt", "authority", "version"} {
		t.Run("forbidden-"+field, func(t *testing.T) {
			f, p, c, proof := m38LabelConfig(t)
			body := fmt.Sprintf(`{"sessionID":"session-a","expectedVersion":1,%q:"forbidden"}`, field)
			w := m38LabelServe(t, f, proof, m38LabelHandler(t, c), m38LabelRequest(f, proof, body))
			if w.Code != http.StatusBadRequest || p.calls != 0 {
				t.Fatalf("undeclared input reached native owner: status=%d calls=%d", w.Code, p.calls)
			}
		})
	}
}

func TestM38CookieLabelUpdateRejectsAlternateEnvelopeBeforeNative(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"method":        func(r *http.Request) { r.Method = http.MethodGet },
		"path":          func(r *http.Request) { r.URL.Path += "/" },
		"escaped-path":  func(r *http.Request) { r.URL.RawPath = "/v1/session/%75pdate" },
		"query-key":     func(r *http.Request) { r.URL.RawQuery = "IdempotencyKey=label-update-original-command" },
		"query-label":   func(r *http.Request) { r.URL.RawQuery = "deviceLabel=ignored" },
		"empty-query":   func(r *http.Request) { r.URL.ForceQuery = true },
		"missing-key":   func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"short-key":     func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("a", 15)) },
		"long-key":      func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("a", 129)) },
		"key-space":     func(r *http.Request) { r.Header.Set("Idempotency-Key", "label update original") },
		"key-unicode":   func(r *http.Request) { r.Header.Set("Idempotency-Key", "label-update-é-original") },
		"key-comma":     func(r *http.Request) { r.Header.Set("Idempotency-Key", "label-update,original") },
		"duplicate-key": func(r *http.Request) { r.Header.Add("Idempotency-Key", r.Header.Get("Idempotency-Key")) },
		"key-cookie": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "IdempotencyKey", Value: "label-update-original-command"})
		},
		"bearer-with-cookie": func(r *http.Request) { r.Header.Set("Authorization", "Bearer ignored") },
		"bearer-only":        func(r *http.Request) { r.Header.Del("Cookie"); r.Header.Set("Authorization", "Bearer ignored") },
		"duplicate-cookie":   func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) },
		"missing-original":   func(r *http.Request) { r.Header.Del("Cookie") },
		"alternate-slot-cookie": func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-1", Value: "unselected"})
		},
		"missing-proof":   func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"malformed-proof": func(r *http.Request) { r.Header.Set("X-CSRF-Token", "not-a-synchronizer") },
		"duplicate-proof": func(r *http.Request) { r.Header.Add("X-CSRF-Token", r.Header.Get("X-CSRF-Token")) },
		"missing-origin-with-referer": func(r *http.Request) {
			r.Header.Del("Origin")
			r.Header.Set("Referer", "https://tenant.example/account")
		},
		"different-trusted-origin": func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"duplicate-origin":         func(r *http.Request) { r.Header.Add("Origin", "https://tenant.example") },
		"http":                     func(r *http.Request) { r.TLS = nil },
		"unmapped-tenant":          func(r *http.Request) { r.Host = "unmapped.example" },
		"trailer-header":           func(r *http.Request) { r.Header.Set("Trailer", "X-Extra") },
		"trailer":                  func(r *http.Request) { r.Trailer = http.Header{"X-Extra": {"value"}} },
		"late-trailer": func(r *http.Request) {
			r.Body = &m38LabelTrailerBody{Reader: strings.NewReader(`{"sessionID":"session-a","expectedVersion":1}`), request: r}
		},
		"form-body": func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") },
	} {
		t.Run(name, func(t *testing.T) {
			f, p, c, proof := m38LabelConfig(t)
			r := m38LabelRequest(f, proof, `{"sessionID":"session-a","expectedVersion":1}`)
			change(r)
			r.RequestURI = r.URL.RequestURI()
			w := m38LabelServe(t, f, proof, m38LabelHandler(t, c), r)
			if w.Code < 400 || w.Code >= 500 || p.calls != 0 {
				t.Fatalf("alternate envelope reached native owner: status=%d calls=%d", w.Code, p.calls)
			}
		})
	}
}

type m38LabelTrailerBody struct {
	*strings.Reader
	request *http.Request
}

func (b *m38LabelTrailerBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.request.Trailer = http.Header{"X-Extra": {"value"}}
	return n, err
}

func (*m38LabelTrailerBody) Close() error { return nil }

func TestM38CookieLabelUpdateHistoricalCommitReturnsOnlyOutcome(t *testing.T) {
	f, p, c, proof := m38LabelConfig(t)
	w := m38LabelServe(t, f, proof, m38LabelHandler(t, c), m38LabelRequest(f, proof, `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"historical"}`))
	var body map[string]any
	want := map[string]any{"commandID": string(p.result.CommandID), "commitOutcome": "committed"}
	if w.Code != http.StatusOK || p.calls != 1 || json.Unmarshal(w.Body.Bytes(), &body) != nil || !reflect.DeepEqual(body, want) {
		t.Fatalf("historical commit was not metadata-only: status=%d calls=%d", w.Code, p.calls)
	}
}

func TestM38CookieLabelUpdatePreservesNativeStoredProofDenial(t *testing.T) {
	f, p, c, proof := m38LabelConfig(t)
	p.result, p.err = session.CookieUpdateResult{}, session.ErrCSRFDenied
	w := m38LabelServe(t, f, proof, m38LabelHandler(t, c), m38LabelRequest(f, proof, `{"sessionID":"session-a","expectedVersion":1}`))
	if w.Code != http.StatusForbidden || p.calls != 1 {
		t.Fatalf("native proof denial was not preserved: status=%d calls=%d", w.Code, p.calls)
	}
	var body map[string]any
	if json.Unmarshal(w.Body.Bytes(), &body) != nil || body["error"] == nil {
		t.Fatal("native proof denial did not return a redacted error")
	}
	for field := range body {
		if field != "error" && field != "commitOutcome" {
			t.Fatal("native proof denial disclosed command or session metadata")
		}
	}
}

func TestM38CookieLabelUpdateWithholdsMetadataOnFailureOrWrongEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*m38LabelOwner)
	}{
		{"backend-error", func(p *m38LabelOwner) {
			p.result = session.CookieUpdateResult{}
			p.err = errors.New("private owner diagnostic")
		}},
		{"empty-success", func(p *m38LabelOwner) { p.result = session.CookieUpdateResult{} }},
		{"foreign-tenant", func(p *m38LabelOwner) { p.result.Recovery.TenantID = "other-tenant" }},
		{"foreign-actor", func(p *m38LabelOwner) { p.result.Recovery.ActorID = "other-user" }},
		{"foreign-record", func(p *m38LabelOwner) { p.result.Recovery.RecordID = "other-session" }},
		{"wrong-operation", func(p *m38LabelOwner) { p.result.Recovery.OperationID = "identity.session.refresh" }},
		{"wrong-command", func(p *m38LabelOwner) { p.result.Recovery.CommandID = "invalid-command" }},
		{"fresh-without-private-proof", func(p *m38LabelOwner) { p.result.Replayed = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p, c, proof := m38LabelConfig(t)
			tc.alter(p)
			w := m38LabelServe(t, f, proof, m38LabelHandler(t, c), m38LabelRequest(f, proof, `{"sessionID":"session-a","expectedVersion":1}`))
			if w.Code != http.StatusServiceUnavailable || p.calls != 1 || strings.Contains(w.Body.String(), "private owner diagnostic") {
				t.Fatalf("operational failure or untrusted result was exposed: status=%d calls=%d", w.Code, p.calls)
			}
			var body map[string]any
			if json.Unmarshal(w.Body.Bytes(), &body) != nil {
				t.Fatal("operational failure did not return redacted JSON")
			}
			for _, field := range []string{"session", "device", "deviceLabel", "csrfToken", "synchronizer", "recovery"} {
				if _, present := body[field]; present {
					t.Fatal("failure disclosed session, label, recovery scope or proof metadata")
				}
			}
		})
	}
}

func FuzzCookieLabelUpdateBoundedMetadata(f *testing.F) {
	for _, seed := range []string{
		`{"sessionID":"session-a","expectedVersion":1}`,
		`{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"Portable"}`,
		`{"sessionID":"session-a","expectedVersion":0}`,
		`{"sessionID":"session-a","expectedVersion":1,"isAdmin":true}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 1024 {
			return
		}
		fixture, owner, config, proof := m38LabelConfig(t)
		w := m38LabelServe(t, fixture, proof, m38LabelHandler(t, config), m38LabelRequest(fixture, proof, body))
		if owner.calls == 0 {
			if w.Code < 400 {
				t.Fatal("an unadmitted request returned a label outcome")
			}
			return
		}
		var fields map[string]json.RawMessage
		in := owner.input
		if owner.calls != 1 || !utf8.ValidString(body) || json.Unmarshal([]byte(body), &fields) != nil || len(fields) < 2 || len(fields) > 3 ||
			len(in.SessionID) < 1 || len(in.SessionID) > 128 || in.ExpectedVersion == 0 || in.ExpectedVersion == ^uint64(0) ||
			len(in.DeviceLabel) > 128 || strings.ContainsFunc(in.DeviceLabel, unicode.IsControl) {
			t.Fatal("unbounded or malformed label input reached the native owner")
		}
		for name := range fields {
			if name != "sessionID" && name != "expectedVersion" && name != "deviceLabel" {
				t.Fatal("an unowned field reached the label command")
			}
		}
	})
}
