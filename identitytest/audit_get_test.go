package identitytest_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

func TestIdentitytestAuditGetPreservesUnreadNativeResponse(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		status int
		body   string
	}{
		{"record", http.StatusOK, `{"record":{"recordID":"audit-Original","fields":[]}}`},
		{"denied", http.StatusForbidden, `{"error":"denied"}`},
		{"rate limited", http.StatusTooManyRequests, `{"error":"rate_limited"}`},
		{"unavailable", http.StatusServiceUnavailable, `{"error":"unavailable"}`},
		{"redirect", http.StatusTemporaryRedirect, `{"native":"redirect"}`},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			request := auditGetRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertAuditGet(t, r, "audit-Original")
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-not-adopted", Path: "/", Secure: true, HttpOnly: true})
				w.WriteHeader(scenario.status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, scenario.body)
				case <-r.Context().Done():
				}
			}))
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("audit get invoked caller redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestAuditGet(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("audit get read the unavailable native body before handoff", err)
			}
			defer response.Body.Close()
			body, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(body) != scenario.body || response.StatusCode != scenario.status || response.Header.Get("X-Native-Outcome") != "retained" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Location") != "https://foreign.invalid/private" || response.Header.Get("Retry-After") != "7" || len(response.Cookies()) != 1 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("audit get consumed, translated or reconstructed native response custody")
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if calls.Load() != 1 || !bounded || !deadline.Equal(wantDeadline) || response.Request.GetBody != nil || response.Request.URL.Path != "/v1/audit/get" || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != originalJar || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
				t.Fatal("audit get changed caller custody, repeated IO or followed a redirect")
			}
		})
	}
}

func TestIdentitytestAuditGetPreservesOriginalRecordSelector(t *testing.T) {
	for _, recordID := range []identity.AuditID{"a", "Audit:Original/part+query?=&%", identity.AuditID(strings.Repeat("R", 128))} {
		t.Run(fmt.Sprint(len(recordID)), func(t *testing.T) {
			var calls atomic.Int32
			request := auditGetRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertAuditGet(t, r, recordID)
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-not-adopted", Path: "/", Secure: true, HttpOnly: true})
			}))
			request.RecordID = recordID
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			request.Client.Transport.(*http.Transport).Protocols = protocols
			for range 2 {
				response, err := identitytest.IdentitytestAuditGet(t, t.Context(), request)
				if err != nil || response == nil {
					t.Fatal("audit get changed a native valid selector or original cookie", err)
				}
				_ = response.Body.Close()
			}
			if calls.Load() != 2 {
				t.Fatal("audit get did not make exactly the two explicit reads")
			}
		})
	}
}

func TestIdentitytestAuditGetRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.AuditGetRequest)
	}{
		{"missing record", func(r *identitytest.AuditGetRequest) { r.RecordID = "" }},
		{"long record", func(r *identitytest.AuditGetRequest) { r.RecordID = identity.AuditID(strings.Repeat("r", 129)) }},
		{"record whitespace", func(r *identitytest.AuditGetRequest) { r.RecordID = "record id" }},
		{"missing session", func(r *identitytest.AuditGetRequest) { r.Session = nil }},
		{"unadopted session", func(r *identitytest.AuditGetRequest) { r.Session = new(identitytest.SessionFixture) }},
		{"foreign cookie origin", func(r *identitytest.AuditGetRequest) { r.Origin = "https://127.0.0.1:1" }},
		{"foreign host", func(r *identitytest.AuditGetRequest) { r.Origin = "https://private.invalid:443" }},
		{"HTTP origin", func(r *identitytest.AuditGetRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"origin path", func(r *identitytest.AuditGetRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.AuditGetRequest) { r.Origin += "?recordID=another" }},
		{"missing client", func(r *identitytest.AuditGetRequest) { r.Client = nil }},
		{"unverified TLS", func(r *identitytest.AuditGetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *identitytest.AuditGetRequest) { r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true }},
		{"HTTP2 protocols", func(r *identitytest.AuditGetRequest) {
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			protocols.SetHTTP2(true)
			r.Client.Transport.(*http.Transport).Protocols = protocols
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			request := auditGetRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			scenario.change(&request)
			response, err := identitytest.IdentitytestAuditGet(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
				t.Fatal("invalid audit get reached network or returned a response")
			}
		})
	}
}

func TestIdentitytestAuditGetLifetimeAndCleanup(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		response, err := identitytest.IdentitytestAuditGet(owner, context.Background(), identitytest.AuditGetRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("audit get accepted absent lifecycle owner")
		}
	}
	if response, err := identitytest.IdentitytestAuditGet(t, nil, identitytest.AuditGetRequest{}); response != nil || err == nil {
		t.Fatal("audit get accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestAuditGet(t, ctx, identitytest.AuditGetRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("audit get lost original cancellation")
	}
	var expired identitytest.AuditGetRequest
	t.Run("fixture lifetime", func(t *testing.T) {
		expired = auditGetRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("expired fixture reached network") }))
	})
	if response, err := identitytest.IdentitytestAuditGet(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("audit get accepted a cleaned-up fixture")
	}
	request := auditGetRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestAuditGet(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("audit get canceled the native body before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("audit get failed to bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel audit get response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close audit get response")
	}
}

func TestIdentitytestAuditGetHonorsEarlierDeadlines(t *testing.T) {
	for _, clientTimeout := range []bool{false, true} {
		t.Run(fmt.Sprint(clientTimeout), func(t *testing.T) {
			request := auditGetRequest(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
			ctx := t.Context()
			if clientTimeout {
				request.Client.Timeout = 50 * time.Millisecond
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
				defer cancel()
			}
			response, err := identitytest.IdentitytestAuditGet(t, ctx, request)
			if response != nil || err == nil {
				t.Fatal("audit get ignored earlier client/context deadline")
			}
			if !clientTimeout && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("audit get lost caller deadline result")
			}
			if clientTimeout {
				if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable {
					t.Fatal("audit get exposed a private transport error instead of its fixed result")
				}
			}
			if strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), string(request.RecordID)) {
				t.Fatal("audit get error disclosed transport, selector or cookie custody")
			}
		})
	}
}

func TestIdentitytestAuditGetPreservesInFlightCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	request := auditGetRequest(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		cancel()
		<-r.Context().Done()
	}))
	response, err := identitytest.IdentitytestAuditGet(t, ctx, request)
	if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatal("audit get lost in-flight cancellation or repeated the native request")
	}
}

func TestAuditGetRequestRedactsCustody(t *testing.T) {
	request := identitytest.AuditGetRequest{Origin: "private-origin", Session: new(identitytest.SessionFixture), RecordID: "private-record"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if printed != "identitytest.AuditGetRequest([REDACTED])" {
			t.Fatal("request formatting traversed selector, session or client custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("audit get request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("audit get request allowed implicit textual export")
	}
}

func TestIdentitytestAuditGetRequiresOrdinaryCookieProfile(t *testing.T) {
	for _, name := range []string{"__Host-identity-account-set", "__Host-identity-account-slot-fixture", "__Host-identity_impersonation", "__Host-identity_impersonation_csrf"} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			input := auditGetRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			policy, err := session.NewCookiePolicy(session.CookieConfig{Name: name, SameSite: http.SameSiteLaxMode})
			if err != nil {
				t.Fatal("cannot construct the reserved test cookie policy")
			}
			original, err := http.NewRequest(http.MethodPost, input.Origin+"/fixture-signin", nil)
			if err != nil {
				t.Fatal("cannot construct the test fixture origin")
			}
			cookie := &http.Cookie{Name: name, Value: "synthetic-other-session", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
			fixture, err := identitytest.NewSessionFixture(t, &http.Response{StatusCode: http.StatusOK,
				Request: original, TLS: &tls.ConnectionState{HandshakeComplete: true}, Header: http.Header{"Set-Cookie": {cookie.String()}}}, policy)
			if err != nil {
				t.Fatal("cannot adopt the reserved test cookie fixture")
			}
			input.Session = &fixture
			result, err := identitytest.IdentitytestAuditGet(t, t.Context(), input)
			if result != nil {
				_ = result.Body.Close()
			}
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || result != nil || calls.Load() != 0 {
				t.Fatal("audit lookup did not reject a non-ordinary cookie before network IO")
			}
		})
	}
}

func auditGetRequest(t *testing.T, handler http.Handler) identitytest.AuditGetRequest {
	t.Helper()
	// This protocol fixture proves cookie transport, not Reference authorization.
	base := sessionGetRequest(t, handler)
	return identitytest.AuditGetRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, RecordID: "audit-Original"}
}

func assertAuditGet(t *testing.T, r *http.Request, recordID identity.AuditID) {
	t.Helper()
	assertEmailAddressRead(t, r)
	query := r.URL.Query()
	if r.ProtoMajor != 1 || r.URL.Path != "/v1/audit/get" || r.URL.EscapedPath() != "/v1/audit/get" || len(query) != 1 || len(query["recordID"]) != 1 || query.Get("recordID") != string(recordID) || r.URL.ForceQuery || len(r.Trailer) != 0 {
		t.Error("audit get changed the exact native bodyless record selector")
	}
}
