package sessionhttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

type privacyRequestEnvelope struct {
	network        *identityhttp.NetworkResolver
	decoder        *identityhttp.RequestDecoder
	csrf           *identityhttp.CSRFDecoder
	token          session.Token
	csrfToken      session.CSRFToken
	wire, csrfWire string
}

func newPrivacyRequestEnvelope(t *testing.T) privacyRequestEnvelope {
	t.Helper()
	config := identityhttp.NetworkConfig{
		Limits:               identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 1024, MaximumDecodedBytes: 1024, MaximumFields: 16, MaximumDepth: 4},
		MaximumForwardedHops: 1,
		TenantHosts:          []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}, {Host: "other.example", TenantID: "tenant-a"}},
	}
	network, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	decoder, err := identityhttp.NewRequestDecoder(config.Limits)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: guard, FormField: "csrf_token"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	csrfToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfWire, err := csrfToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return privacyRequestEnvelope{network: network, decoder: decoder, csrf: csrf, token: token, csrfToken: csrfToken, wire: wire, csrfWire: csrfWire}
}

func (f privacyRequestEnvelope) request(body string) *http.Request {
	if strings.HasSuffix(body, "}") && !strings.Contains(body, `"password"`) {
		separator := ","
		if body == "{}" {
			separator = ""
		}
		body = strings.TrimSuffix(body, "}") + separator + `"password":"synthetic-request-credential"}`
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/privacy-export/request", strings.NewReader(body))
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.7:1234", &tls.ConnectionState{}
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", f.csrfWire)
	r.Header.Set("Idempotency-Key", "Original-Retry_Key.1")
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: f.wire})
	return r
}

func (f privacyRequestEnvelope) decode(r *http.Request) (privacyExportRequestIngress, error) {
	return decodePrivacyExportRequest(r, "https://tenant.example", "__Host-identity_session", f.network, f.decoder, f.csrf)
}

func TestPrivacyExportRequestEnvelopePreservesOriginalKeyCookieAndCSRF(t *testing.T) {
	f := newPrivacyRequestEnvelope(t)
	in, err := f.decode(f.request(`{"scope":"subject","format":"identity-portable-json-v1"}`))
	if err != nil || in.input.Scope != "subject" || in.input.ExportFormat != "identity-portable-json-v1" || in.input.Source.TenantID != "tenant-a" || in.input.Origin != "https://tenant.example" || in.input.Source.Credential.Kind() != session.CredentialCookie {
		t.Fatal("bounded request envelope did not preserve the mapped subject scope", err)
	}
	t.Cleanup(func() { in.input.Password.Destroy() })
	if err := in.input.Password.Use(func(value []byte) error {
		if string(value) != "synthetic-request-credential" {
			t.Error("wire-only credential changed before native custody")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wantKey, err := identity.NewIdempotencyKey([]byte("Original-Retry_Key.1"))
	if err != nil {
		t.Fatal(err)
	}
	wantDigest, err := wantKey.Digest([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	gotDigest, err := in.input.Key.Digest([32]byte{1})
	if err != nil || gotDigest != wantDigest {
		t.Fatal("request normalized or replaced the original retry key", err)
	}
	key, err := session.NewDigestKey(2, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	wantCookie, err := f.token.Digest(key, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	gotCookie, err := in.input.Source.Credential.Digest(key, "tenant-a")
	if err != nil || gotCookie != wantCookie {
		t.Fatal("request replaced the original ordinary cookie", err)
	}
	csrfKey, err := session.NewCSRFKey(2, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	binding := session.CSRFBinding{TenantID: "tenant-a", SessionID: "session-a", SessionVersion: 1}
	wantCSRF, err := f.csrfToken.Digest(csrfKey, binding)
	if err != nil {
		t.Fatal(err)
	}
	gotCSRF, err := in.input.CSRF.Digest(csrfKey, binding)
	if err != nil || !reflect.DeepEqual(gotCSRF, wantCSRF) {
		t.Fatal("request replaced its stored synchronizer input", err)
	}
	if _, err := json.Marshal(in.input); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("request credentials became serializable", err)
	}
	if _, err := in.input.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("request credentials became text serializable", err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		if got := fmt.Sprintf(verb, in.input); strings.Contains(got, f.wire) || strings.Contains(got, f.csrfWire) || strings.Contains(got, "Original-Retry_Key.1") || strings.Contains(got, "synthetic-request-credential") {
			t.Fatal("borrowed request credentials entered diagnostics")
		}
	}
}

func TestPrivacyExportRequestEnvelopeRejectsUndeclaredScopeAndAuthority(t *testing.T) {
	for _, body := range []string{
		`{}`, `{"scope":"subject"}`, `{"scope":null,"format":"identity-portable-json-v1"}`,
		`{"scope":["subject"],"format":"identity-portable-json-v1"}`, `{"scope":"accounts","format":"identity-portable-json-v1"}`,
		`{"scope":"subject","format":"csv"}`, `{"scope":"subject","format":null}`,
		`{"scope":"subject","format":"identity-portable-json-v1","password":""}`,
		`{"scope":"subject","format":"identity-portable-json-v1","password":null}`,
		`{"scope":"subject","format":"identity-portable-json-v1","password":7}`,
		`{"Scope":"subject","format":"identity-portable-json-v1"}`, `{"scope":"subject","scope":"subject","format":"identity-portable-json-v1"}`,
		`{"scope":"subject","format":"identity-portable-json-v1","tenantID":"other"}`,
		`{"scope":"subject","format":"identity-portable-json-v1","userID":"other"}`,
		`{"scope":"subject","format":"identity-portable-json-v1","expectedVersion":1}`,
		`{"scope":"subject","format":"identity-portable-json-v1","jobID":"selected"}`,
		`{"scope":"subject","format":"identity-portable-json-v1","projections":[]}`,
		`{"scope":"subject","format":"identity-portable-json-v1","prepared":{}}`,
		`{"scope":"subject","format":"identity-portable-json-v1","proof":"asserted"}`,
		`{"scope":"subject","format":"identity-portable-json-v1","currentPassword":"not-a-declared-field"}`,
		`{"scope":"subject","format":"identity-portable-json-v1","idempotencyKey":"body-key"}`,
		`{"scope":"` + strings.Repeat("s", 1100) + `","format":"identity-portable-json-v1"}`,
	} {
		t.Run(body, func(t *testing.T) {
			f := newPrivacyRequestEnvelope(t)
			in, err := f.decode(f.request(body))
			defer in.input.Password.Destroy()
			if err == nil {
				t.Fatal("undeclared scope, format or authority was accepted")
			}
		})
	}
}

func TestPrivacyExportRequestEnvelopeRejectsMissingOrAmbiguousCustody(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"missing key":            func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"duplicate key":          func(r *http.Request) { r.Header.Add("Idempotency-Key", "Original-Retry_Key.1") },
		"empty key":              func(r *http.Request) { r.Header.Set("Idempotency-Key", "") },
		"missing cookie":         func(r *http.Request) { r.Header.Del("Cookie") },
		"duplicate cookie":       func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) },
		"bearer":                 func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"missing CSRF":           func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"missing Origin":         func(r *http.Request) { r.Header.Del("Origin") },
		"foreign Origin":         func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"same tenant other host": func(r *http.Request) { r.Host = "other.example" },
		"plaintext":              func(r *http.Request) { r.TLS = nil },
		"query":                  func(r *http.Request) { r.URL.RawQuery = "scope=subject" },
		"empty query":            func(r *http.Request) { r.URL.ForceQuery = true },
		"trailer":                func(r *http.Request) { r.Trailer = http.Header{"X-Other": nil} },
		"wrong method":           func(r *http.Request) { r.Method = http.MethodGet },
		"wrong path":             func(r *http.Request) { r.URL.Path += "/" },
		"escaped path":           func(r *http.Request) { r.URL.RawPath = "/v1/privacy-export/%72equest" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newPrivacyRequestEnvelope(t)
			r := f.request(`{"scope":"subject","format":"identity-portable-json-v1"}`)
			change(r)
			_, err := f.decode(r)
			if err == nil {
				t.Fatal("ambiguous or missing original custody was accepted")
			}
			w := httptest.NewRecorder()
			rejectPrivacyExportStatus(w, err)
			if w.Code < 400 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatal("request rejection did not keep no-store cookie custody")
			}
			if strings.Contains(w.Body.String(), f.wire) || strings.Contains(w.Body.String(), f.csrfWire) {
				t.Fatal("request rejection disclosed credentials")
			}
		})
	}
}

// The decoder refuses a missing request or URL itself, before any custody.
func TestPrivacyExportRequestEnvelopeRefusesAMissingRequestOrURL(t *testing.T) {
	f := newPrivacyRequestEnvelope(t)
	if _, err := f.decode(nil); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a nil request was decoded", err)
	}
	r := f.request(`{"scope":"subject","format":"identity-portable-json-v1"}`)
	r.URL = nil
	if _, err := f.decode(r); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a request without a URL was decoded", err)
	}
}

// A decoded password is handed to the request's custody attempt; a request
// without one is refused and its password destroyed at once.
func TestPrivacyExportRequestCustodyDestroysAPasswordWithoutAnAttempt(t *testing.T) {
	f := newPrivacyRequestEnvelope(t)
	body := `{"scope":"subject","format":"identity-portable-json-v1"}`
	var decoded privacyExportRequestIngress
	custody := privacyExportRequestCustody(func(r *http.Request) (privacyExportRequestIngress, error) {
		in, err := f.decode(r)
		decoded = in
		return in, err
	})
	out, err := custody(f.request(body))
	if !errors.Is(err, identityhttp.ErrUnavailable) || !reflect.DeepEqual(out, privacyExportRequestIngress{}) || decoded.input.Password.Len() != 0 {
		t.Fatalf("a request without custody kept its password: err=%v len=%d", err, decoded.input.Password.Len())
	}
	attempt := &privacyExportRequestAttempt{}
	r := f.request(body)
	r = r.WithContext(context.WithValue(r.Context(), privacyExportRequestAttemptKey{}, attempt))
	out, err = custody(r)
	if err != nil || out.input.Password.Len() == 0 || attempt.password.Len() != out.input.Password.Len() {
		t.Fatal("the custody attempt did not receive the password", err)
	}
	attempt.password.Destroy()
	if out.input.Password.Len() != 0 {
		t.Fatal("the attempt does not own the request's password")
	}
}
