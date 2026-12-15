package identitytest

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

const privacyRequestTestCookie = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
const privacyRequestTestCSRF = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
const privacyRequestTestPassword = "synthetic original \"password\"\nwith ü"

func TestIdentitytestPrivacyExportRequestExactOriginalAndExplicitRepeat(t *testing.T) {
	var calls atomic.Int32
	var input PrivacyExportRequest
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assertPrivacyRequestWire(t, r, input)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, `{"commandID":"AQEBAQEBAQEBAQEBAQEBAQ","commitOutcome":"committed","jobID":"AgICAgICAgICAgICAgICAg","status":"queued"}`)
	}))
	t.Cleanup(server.Close)
	input = privacyRequestTestInput(t, server)
	password := privacyRequestTestSecret(t, privacyRequestTestPassword)
	ambient := &privacyRequestTestJar{}
	input.Client.Jar = ambient
	input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("borrowed redirect policy used"); return nil }
	transport := input.Client.Transport
	for range 2 {
		response, err := IdentitytestPrivacyExportRequest(t, t.Context(), input, password)
		if err != nil || response == nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("original request did not complete over verified TLS")
		}
		wire, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || !strings.Contains(string(wire), `"status":"queued"`) {
			t.Fatal("original response was not preserved")
		}
		if response.Request.GetBody != nil || response.Request.Header.Get("Idempotency-Key") != input.RequestKey {
			t.Fatal("original request key changed or acquired automatic body replay")
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > maximumPasswordLoginTime {
			t.Fatal("returned response escaped the request lifetime bound")
		}
		if _, err := response.Request.Body.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("spent password request body remained readable after handoff")
		}
		if err := password.Use(func(raw []byte) error {
			if string(raw) != privacyRequestTestPassword {
				t.Error("helper changed caller-owned password custody")
			}
			return nil
		}); err != nil {
			t.Fatal("helper destroyed the borrowed password")
		}
	}
	if calls.Load() != 2 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || input.Client.Transport != transport || input.Client.Jar != ambient || input.Client.Timeout != 0 {
		t.Fatal("helper performed extra requests or changed borrowed client custody")
	}
}

func TestIdentitytestPrivacyExportRequestReturnsOriginalUnreadResponse(t *testing.T) {
	for _, status := range []int{200, 403, 503, 307} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "/must-not-follow")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("Set-Cookie", "__Host-identity=not-adopted; Path=/; Secure; HttpOnly")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, "synthetic-unread-original-result")
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(server.Close)
			input := privacyRequestTestInput(t, server)
			response, err := IdentitytestPrivacyExportRequest(t, t.Context(), input, privacyRequestTestSecret(t, privacyRequestTestPassword))
			close(release)
			if err != nil || response == nil {
				t.Fatal("helper read the response body before handoff")
			}
			wire, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || string(wire) != "synthetic-unread-original-result" || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || len(response.Cookies()) != 1 || calls.Load() != 1 {
				t.Fatal("helper interpreted, followed or retried the original result")
			}
		})
	}
}

func TestIdentitytestPrivacyExportRequestRejectsInvalidLocalCustodyBeforeIO(t *testing.T) {
	for _, candidate := range []struct {
		name     string
		change   func(*PrivacyExportRequest)
		password string
	}{
		{name: "missing original key", change: func(r *PrivacyExportRequest) { r.RequestKey = "" }, password: privacyRequestTestPassword},
		{name: "missing original csrf", change: func(r *PrivacyExportRequest) { r.CSRF = "" }, password: privacyRequestTestPassword},
		{name: "missing original browser", change: func(r *PrivacyExportRequest) { r.Session = SessionFixture{} }, password: privacyRequestTestPassword},
		{name: "empty password"},
		{name: "unrepresentable password", password: string([]byte{0xff})},
		{name: "encoded password exceeds body bound", password: strings.Repeat("\n", maximumPasswordLoginBytes/2)},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(503) }))
			t.Cleanup(server.Close)
			input := privacyRequestTestInput(t, server)
			if candidate.change != nil {
				candidate.change(&input)
			}
			var password primitive.Secret
			if candidate.password != "" {
				password = privacyRequestTestSecret(t, candidate.password)
			}
			response, err := IdentitytestPrivacyExportRequest(t, t.Context(), input, password)
			if err == nil || response != nil || calls.Load() != 0 {
				t.Fatal("invalid local custody sent a request")
			}
		})
	}
}

func TestIdentitytestPrivacyExportRequestPreservesCancellationAndCleanup(t *testing.T) {
	t.Run("shorter client timeout is not caller cancellation", func(t *testing.T) {
		var calls atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
		}))
		t.Cleanup(server.Close)
		input := privacyRequestTestInput(t, server)
		input.Client.Timeout = 50 * time.Millisecond
		response, err := IdentitytestPrivacyExportRequest(t, t.Context(), input, privacyRequestTestSecret(t, privacyRequestTestPassword))
		if response != nil || err == nil || errors.Is(err, context.Canceled) || strings.Contains(err.Error(), input.Origin) || calls.Load() != 1 {
			t.Fatal("shorter client deadline became caller cancellation, disclosed transport data or retried")
		}
	})
	for _, cleanup := range []bool{false, true} {
		t.Run(fmt.Sprint(cleanup), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			input := privacyRequestTestInput(t, server)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var response *http.Response
			invoke := func(owner *testing.T) {
				var err error
				response, err = IdentitytestPrivacyExportRequest(owner, ctx, input, privacyRequestTestSecret(t, privacyRequestTestPassword))
				if err != nil {
					owner.Fatal("request failed before response cleanup")
				}
			}
			if cleanup {
				t.Run("request owner", invoke)
			} else {
				invoke(t)
				cancel()
			}
			if response == nil {
				t.Fatal("request did not hand off a response")
			}
			if _, err := response.Body.Read(make([]byte, 1)); err == nil {
				t.Fatal("response lifetime escaped cancellation or test cleanup")
			}
			_ = response.Body.Close()
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestPrivacyExportRequest(t, ctx, PrivacyExportRequest{}, primitive.Secret{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("original pre-cancellation was not preserved")
	}
	if response, err := IdentitytestPrivacyExportRequest(nil, t.Context(), PrivacyExportRequest{}, primitive.Secret{}); response != nil || err == nil {
		t.Fatal("request accepted a missing owner")
	}
	if response, err := IdentitytestPrivacyExportRequest(t, nil, PrivacyExportRequest{}, primitive.Secret{}); response != nil || err == nil {
		t.Fatal("request accepted a missing context")
	}
}

func TestPrivacyExportRequestWithholdsBorrowedCustody(t *testing.T) {
	input := PrivacyExportRequest{Origin: "private-origin", CSRF: "private-csrf", RequestKey: "private-original-key"}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, input); got != "identitytest.PrivacyExportRequest([REDACTED])" {
			t.Fatal("diagnostics exposed borrowed request custody")
		}
	}
	if _, err := json.Marshal(input); err == nil {
		t.Fatal("JSON exported borrowed request custody")
	}
	if _, err := input.MarshalText(); err == nil {
		t.Fatal("text exported borrowed request custody")
	}
}

func privacyRequestTestInput(t testing.TB, server *httptest.Server) PrivacyExportRequest {
	t.Helper()
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal("ordinary cookie policy unavailable")
	}
	cookie, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("ordinary cookie attributes unavailable")
	}
	cookie.Value, cookie.MaxAge, cookie.Expires = privacyRequestTestCookie, 0, time.Time{}
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal("fixture origin unavailable")
	}
	// This adoption is a transport-custody fixture, not native signin evidence.
	fixture, err := NewSessionFixture(t, &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Set-Cookie": {cookie.String()}}, Request: &http.Request{URL: origin}, TLS: &tls.ConnectionState{HandshakeComplete: true}}, policy)
	if err != nil {
		t.Fatal("ordinary transport fixture unavailable")
	}
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	return PrivacyExportRequest{Client: &client, Origin: server.URL, Session: fixture, CSRF: privacyRequestTestCSRF, RequestKey: "original-privacy-export-key"}
}

func privacyRequestTestSecret(t testing.TB, value string) primitive.Secret {
	t.Helper()
	raw := []byte(value)
	password, err := primitive.NewSecret(raw)
	clear(raw)
	if err != nil {
		t.Fatal("opaque synthetic password unavailable")
	}
	t.Cleanup(password.Destroy)
	return password
}

func assertPrivacyRequestWire(t *testing.T, r *http.Request, input PrivacyExportRequest) {
	t.Helper()
	if r.ProtoMajor != 1 || r.Method != "POST" || r.URL.RequestURI() != "/v1/privacy-export/request" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength <= 0 {
		t.Error("helper changed the exact native HTTP/1 POST")
	}
	wire, err := io.ReadAll(r.Body)
	var fields map[string]string
	if err != nil || json.Unmarshal(wire, &fields) != nil || len(fields) != 3 || fields["scope"] != "subject" || fields["format"] != "identity-portable-json-v1" || fields["password"] != privacyRequestTestPassword {
		t.Error("helper changed the closed original wire intent or password")
	}
	clear(wire)
	if r.Header.Get("Origin") != input.Origin || r.Header.Get("X-CSRF-Token") != input.CSRF || r.Header.Get("Idempotency-Key") != input.RequestKey || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
		t.Error("helper replaced original browser provenance or keyed custody")
	}
	cookies := r.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-identity" || cookies[0].Value != privacyRequestTestCookie {
		t.Error("helper replaced original browser custody")
	}
}

type privacyRequestTestJar struct{ reads, writes atomic.Int32 }

func (j *privacyRequestTestJar) Cookies(*url.URL) []*http.Cookie     { j.reads.Add(1); return nil }
func (j *privacyRequestTestJar) SetCookies(*url.URL, []*http.Cookie) { j.writes.Add(1) }
