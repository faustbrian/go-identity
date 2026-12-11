package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

func TestIdentitytestSessionGetPreservesUnreadNativeResponse(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		status int
		body   string
	}{
		{"authenticated", http.StatusOK, `{"authenticated":true,"principal":{"tenantID":"tenant","userID":"user"},"session":{"id":"session"},"needsRefresh":false}`},
		{"enriched", http.StatusOK, `{"authenticated":true,"principal":{"tenantID":"tenant","userID":"user"},"session":{"id":"session"},"needsRefresh":false,"enrichment":{"schemaVersion":"7","values":{"label":"Display label","userID":"Display user label"}}}`},
		{"unauthenticated", http.StatusOK, `{"authenticated":false,"needsRefresh":false}`},
		{"forbidden", http.StatusForbidden, `{"error":"denied"}`},
		{"rate limited", http.StatusTooManyRequests, `{"error":"rate_limited"}`},
		{"unavailable", http.StatusServiceUnavailable, `{"error":"unavailable"}`},
		{"redirect", http.StatusTemporaryRedirect, `{"native":"redirect"}`},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			request := sessionGetRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertSessionGet(t, r)
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Native-Outcome", "retained")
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
				t.Error("session get invoked caller redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestSessionGet(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("session get read the unavailable native body before handoff", err)
			}
			defer response.Body.Close()
			body, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(body) != scenario.body || response.StatusCode != scenario.status || response.Header.Get("X-Native-Outcome") != "retained" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Location") != "https://foreign.invalid/private" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("session get consumed, translated or reconstructed native response custody")
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if calls.Load() != 1 || !bounded || !deadline.Equal(wantDeadline) || response.Request.GetBody != nil || response.Request.URL.Path != "/v1/session/get" || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != originalJar || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
				t.Fatal("session get changed caller custody, repeated IO or followed a redirect")
			}
		})
	}
}

func TestIdentitytestSessionGetPreservesResponseAfterCookieExpiresInFlight(t *testing.T) {
	const nativeBody = `{"authenticated":true,"needsRefresh":false}`
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "synthetic-inventory-original", session.PersistentSession, time.Now())
	cookie.Expires = time.Now().Truncate(time.Second).Add(3 * time.Second)
	cookie.MaxAge = 3
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fixture-signin" {
			http.SetCookie(w, &cookie)
			return
		}
		assertSessionGet(t, r)
		if !time.Now().Before(cookie.Expires) {
			t.Error("test did not send the original cookie before its expiry")
		}
		timer := time.NewTimer(time.Until(cookie.Expires) + 10*time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
			_, _ = io.WriteString(w, nativeBody)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	client := passwordLoginRequest(t, server).Client
	t.Cleanup(client.CloseIdleConnections)
	signin, err := client.Get(server.URL + "/fixture-signin")
	if err != nil {
		t.Fatal("could not obtain original HTTPS cookie response", err)
	}
	defer signin.Body.Close()
	fixture, err := identitytest.NewSessionFixture(t, signin, policy)
	if err != nil {
		t.Fatal("could not adopt the short-lived original cookie", err)
	}
	response, err := identitytest.IdentitytestSessionGet(t, t.Context(), identitytest.SessionGetRequest{Client: client, Origin: server.URL, Session: &fixture})
	if err != nil || response == nil {
		t.Fatal("completed native response was lost when the sent cookie expired", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(body) != nativeBody {
		t.Fatal("native in-flight response was consumed or altered", err)
	}
}

func TestIdentitytestSessionGetRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.SessionGetRequest)
	}{
		{"missing session", func(r *identitytest.SessionGetRequest) { r.Session = nil }},
		{"unadopted session", func(r *identitytest.SessionGetRequest) { r.Session = new(identitytest.SessionFixture) }},
		{"foreign cookie origin", func(r *identitytest.SessionGetRequest) { r.Origin = "https://127.0.0.1:1" }},
		{"foreign host", func(r *identitytest.SessionGetRequest) { r.Origin = "https://private.invalid:443" }},
		{"HTTP origin", func(r *identitytest.SessionGetRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"origin path", func(r *identitytest.SessionGetRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.SessionGetRequest) { r.Origin += "?targetSubjectID=other" }},
		{"missing client", func(r *identitytest.SessionGetRequest) { r.Client = nil }},
		{"unverified TLS", func(r *identitytest.SessionGetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			request := sessionGetRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			scenario.change(&request)
			response, err := identitytest.IdentitytestSessionGet(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
				t.Fatal("invalid session get reached network or returned a response")
			}
		})
	}
}

func TestIdentitytestSessionGetLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		response, err := identitytest.IdentitytestSessionGet(owner, context.Background(), identitytest.SessionGetRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("session get accepted absent lifecycle owner")
		}
	}
	if response, err := identitytest.IdentitytestSessionGet(t, nil, identitytest.SessionGetRequest{}); response != nil || err == nil {
		t.Fatal("session get accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestSessionGet(t, ctx, identitytest.SessionGetRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("session get lost original cancellation")
	}
	var expired identitytest.SessionGetRequest
	t.Run("fixture lifetime", func(t *testing.T) {
		expired = sessionGetRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("expired fixture reached network") }))
	})
	if response, err := identitytest.IdentitytestSessionGet(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("session get accepted a cleaned-up fixture")
	}
	request := sessionGetRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestSessionGet(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("session get canceled caller-owned body before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("session get failed to bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel session get response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close session get response")
	}
}

func TestIdentitytestSessionGetHonorsInFlightCancellationAndClientTimeout(t *testing.T) {
	for _, clientTimeout := range []bool{false, true} {
		t.Run(fmt.Sprint(clientTimeout), func(t *testing.T) {
			request := sessionGetRequest(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
			ctx := t.Context()
			if clientTimeout {
				request.Client.Timeout = 50 * time.Millisecond
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
				defer cancel()
			}
			response, err := identitytest.IdentitytestSessionGet(t, ctx, request)
			if response != nil || err == nil {
				t.Fatal("session get ignored earlier client/context deadline")
			}
			if !clientTimeout && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("session get lost caller deadline result")
			}
			if strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), "synthetic") {
				t.Fatal("session get error disclosed transport or cookie custody")
			}
		})
	}
}

func TestSessionGetRequestRedactsCustody(t *testing.T) {
	request := identitytest.SessionGetRequest{Origin: "private-origin", Session: new(identitytest.SessionFixture)}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if printed != "identitytest.SessionGetRequest([REDACTED])" {
			t.Fatal("request formatting traversed session or client custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("session get request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("session get request allowed implicit textual export")
	}
}

func sessionGetRequest(t *testing.T, handler http.Handler) identitytest.SessionGetRequest {
	t.Helper()
	// This protocol fixture proves cookie transport, not Reference authentication.
	// Actual committed signin is covered by the primary-owned Reference consumer.
	base := inventoryRequest(t, handler)
	return identitytest.SessionGetRequest{Client: base.Client, Origin: base.Origin, Session: base.Session}
}

func assertSessionGet(t *testing.T, r *http.Request) {
	t.Helper()
	assertEmailAddressRead(t, r)
	if r.URL.Path != "/v1/session/get" || r.URL.EscapedPath() != "/v1/session/get" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		t.Error("session get changed the exact native unkeyed request envelope")
	}
}
