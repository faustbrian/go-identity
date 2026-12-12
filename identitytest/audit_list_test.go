package identitytest_test

import (
	"context"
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
)

func TestIdentitytestAuditListPreservesUnreadNativeResponse(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		status int
		body   string
	}{
		{"page", http.StatusOK, `{"records":[{"recordId":"native-record"}],"nextCursor":"native.next_cursor-1"}`},
		{"empty", http.StatusOK, `{"records":[],"nextCursor":""}`},
		{"forbidden", http.StatusForbidden, `{"error":"forbidden"}`},
		{"rate limited", http.StatusTooManyRequests, `{"error":"rate_limited"}`},
		{"unavailable", http.StatusServiceUnavailable, `{"error":"unavailable"}`},
		{"redirect", http.StatusTemporaryRedirect, `{"native":"redirect"}`},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			request := auditListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertAuditListRequest(t, r, true)
				if r.URL.Query().Get("cursor") != "native.next_cursor-1" || len(r.URL.Query()) != 4 {
					t.Error("audit list changed the original native cursor")
				}
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true})
				w.WriteHeader(scenario.status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, scenario.body)
				case <-r.Context().Done():
				}
			}))
			request.Cursor = "native.next_cursor-1"
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("audit list invoked caller redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestAuditList(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("audit list did not return before the native body became available", err)
			}
			defer response.Body.Close()
			body, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(body) != scenario.body || response.StatusCode != scenario.status || response.Header.Get("X-Native-Outcome") != "retained" || response.Header.Get("Location") != "https://foreign.invalid/private" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Retry-After") != "7" || len(response.Cookies()) != 1 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("audit list consumed, translated or reconstructed native response custody")
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if calls.Load() != 1 || !bounded || !deadline.Equal(wantDeadline) || response.Request.GetBody != nil || response.ProtoMajor != 1 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != originalJar || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
				t.Fatal("audit list repeated IO, changed caller custody or followed a redirect")
			}
		})
	}
}

func TestIdentitytestAuditListOriginalCookieIsNotReplaced(t *testing.T) {
	var calls atomic.Int32
	request := auditListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assertAuditListRequest(t, r, true)
		http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true})
		_, _ = io.WriteString(w, `{"records":[],"nextCursor":""}`)
	}))
	for range 2 {
		response, err := identitytest.IdentitytestAuditList(t, t.Context(), request)
		if err != nil || response == nil {
			t.Fatal("audit list lost original cookie custody", err)
		}
		if err := response.Body.Close(); err != nil {
			t.Fatal("could not close native response", err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("audit list fetched an extra page or omitted a selected request")
	}
}

func TestIdentitytestAuditListAnonymousNativeDenial(t *testing.T) {
	request := auditListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertAuditListRequest(t, r, false)
		if len(r.URL.Query()) != 3 || r.URL.Query().Has("cursor") {
			t.Error("audit list added an omitted cursor or extra query")
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"forbidden"}`)
	}))
	request.Session = nil
	response, err := identitytest.IdentitytestAuditList(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("anonymous audit list did not retain the native denial", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusForbidden || string(body) != `{"error":"forbidden"}` {
		t.Fatal("audit list converted an anonymous native denial to success")
	}
}

func TestIdentitytestAuditListRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.AuditListRequest)
	}{
		{"zero from", func(r *identitytest.AuditListRequest) { r.From = time.Time{} }},
		{"zero to", func(r *identitytest.AuditListRequest) { r.To = time.Time{} }},
		{"non UTC", func(r *identitytest.AuditListRequest) { r.From = r.From.In(time.FixedZone("offset", 3600)) }},
		{"year zero", func(r *identitytest.AuditListRequest) { r.From = time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"year ten thousand", func(r *identitytest.AuditListRequest) { r.To = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"reversed range", func(r *identitytest.AuditListRequest) { r.To = r.From.Add(-time.Nanosecond) }},
		{"range too wide", func(r *identitytest.AuditListRequest) { r.To = r.From.Add(31*24*time.Hour + time.Nanosecond) }},
		{"zero limit", func(r *identitytest.AuditListRequest) { r.Limit = 0 }},
		{"excess limit", func(r *identitytest.AuditListRequest) { r.Limit = 501 }},
		{"long cursor", func(r *identitytest.AuditListRequest) { r.Cursor = strings.Repeat("a", 1025) }},
		{"cursor whitespace", func(r *identitytest.AuditListRequest) { r.Cursor = "native cursor" }},
		{"unadopted session", func(r *identitytest.AuditListRequest) { r.Session = new(identitytest.SessionFixture) }},
		{"foreign cookie origin", func(r *identitytest.AuditListRequest) { r.Origin = "https://127.0.0.1:1" }},
		{"HTTP origin", func(r *identitytest.AuditListRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"origin path", func(r *identitytest.AuditListRequest) { r.Origin += "/" }},
		{"missing client", func(r *identitytest.AuditListRequest) { r.Client = nil }},
		{"unverified TLS", func(r *identitytest.AuditListRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt in", func(r *identitytest.AuditListRequest) { r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true }},
		{"HTTP2 protocols", func(r *identitytest.AuditListRequest) {
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			protocols.SetHTTP2(true)
			r.Client.Transport.(*http.Transport).Protocols = protocols
		}},
		{"no HTTP1", func(r *identitytest.AuditListRequest) {
			r.Client.Transport.(*http.Transport).Protocols = new(http.Protocols)
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			request := auditListRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			scenario.change(&request)
			response, err := identitytest.IdentitytestAuditList(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
				t.Fatal("invalid audit list reached network or returned a response")
			}
		})
	}
}

func TestIdentitytestAuditListNativeBounds(t *testing.T) {
	for _, sameInstant := range []bool{false, true} {
		t.Run(fmt.Sprint(sameInstant), func(t *testing.T) {
			var wantFrom, wantTo string
			cursor := strings.Repeat("a", 1020) + "._-A"
			request := auditListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				query := r.URL.Query()
				if len(query) != 4 || query.Get("from") != wantFrom || query.Get("to") != wantTo || query.Get("limit") != "500" || query.Get("cursor") != cursor {
					t.Error("audit list altered native inclusive bounds, maximum limit or opaque cursor")
				}
				_, _ = io.WriteString(w, `{"records":[],"nextCursor":""}`)
			}))
			request.Limit, request.Cursor = 500, cursor
			request.To = request.From.Add(31 * 24 * time.Hour)
			if sameInstant {
				request.To = request.From
			}
			wantFrom, wantTo = request.From.Format(time.RFC3339Nano), request.To.Format(time.RFC3339Nano)
			response, err := identitytest.IdentitytestAuditList(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("audit list rejected native boundary values", err)
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestAuditListLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		response, err := identitytest.IdentitytestAuditList(owner, context.Background(), identitytest.AuditListRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("audit list accepted absent test lifecycle owner")
		}
	}
	if response, err := identitytest.IdentitytestAuditList(t, nil, identitytest.AuditListRequest{}); response != nil || err == nil {
		t.Fatal("audit list accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestAuditList(t, ctx, identitytest.AuditListRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("audit list lost original cancellation")
	}
	var expired identitytest.AuditListRequest
	t.Run("fixture lifetime", func(t *testing.T) {
		expired = auditListRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("cleaned fixture reached network") }))
	})
	if response, err := identitytest.IdentitytestAuditList(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("audit list accepted a cleaned-up original fixture")
	}
	request := auditListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestAuditList(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("audit list canceled response custody before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("audit list did not bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel audit list IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the native response body")
	}
}

func TestIdentitytestAuditListHonorsEarlierDeadlines(t *testing.T) {
	for _, clientTimeout := range []bool{false, true} {
		t.Run(fmt.Sprint(clientTimeout), func(t *testing.T) {
			request := auditListRequest(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
			ctx := t.Context()
			if clientTimeout {
				request.Client.Timeout = 50 * time.Millisecond
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
				defer cancel()
			}
			response, err := identitytest.IdentitytestAuditList(t, ctx, request)
			if response != nil || err == nil {
				t.Fatal("audit list ignored the earlier IO deadline")
			}
			if clientTimeout {
				if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || request.Client.Timeout != 50*time.Millisecond {
					t.Fatal("audit list changed client timeout or exposed transport details")
				}
			} else if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("audit list lost the caller's original deadline error")
			}
			if strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), "synthetic") {
				t.Fatal("audit list error disclosed original cookie or origin")
			}
		})
	}
}

func TestAuditListRequestRedactsCustody(t *testing.T) {
	request := identitytest.AuditListRequest{Origin: "private-origin", Session: new(identitytest.SessionFixture), Cursor: "private-cursor", From: time.Now().UTC()}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if printed != "identitytest.AuditListRequest([REDACTED])" {
			t.Fatal("audit list formatting disclosed private request data")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("audit list allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("audit list allowed implicit textual export")
	}
}

func auditListRequest(t *testing.T, handler http.Handler) identitytest.AuditListRequest {
	t.Helper()
	// This protocol fixture proves cookie transport, not Reference authentication.
	// The primary-owned Reference consumer supplies actual committed signin.
	base := inventoryRequest(t, handler)
	from := time.Date(2026, 12, 1, 12, 30, 0, 123456789, time.UTC)
	return identitytest.AuditListRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, From: from, To: from.Add(time.Hour), Limit: 1}
}

func assertAuditListRequest(t *testing.T, r *http.Request, authenticated bool) {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.Method != http.MethodGet || r.URL.Path != "/v1/audit/list" || r.URL.EscapedPath() != "/v1/audit/list" || r.ProtoMajor != 1 || r.Header.Get("Origin") != "https://"+r.Host {
		t.Error("audit list changed the exact-origin bodyless native HTTP/1 GET")
	}
	query := r.URL.Query()
	from := time.Date(2026, 12, 1, 12, 30, 0, 123456789, time.UTC)
	if query.Get("from") != from.Format(time.RFC3339Nano) || query.Get("to") != from.Add(time.Hour).Format(time.RFC3339Nano) || query.Get("limit") != "1" {
		t.Error("audit list changed selected native recorded-time bounds or limit")
	}
	for name, values := range query {
		if len(values) != 1 || name != "from" && name != "to" && name != "limit" && name != "cursor" {
			t.Error("audit list added a duplicate or non-native query input")
		}
	}
	if authenticated {
		cookie, err := r.Cookie("__Host-identity")
		if err != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 {
			t.Error("audit list lost isolated original ordinary-cookie custody")
		}
	} else if len(r.Cookies()) != 0 {
		t.Error("anonymous audit list sent ambient cookie custody")
	}
	for _, header := range []string{"Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
		if len(r.Header.Values(header)) != 0 {
			t.Error("audit list added alternate authority or mutation inputs")
		}
	}
}
