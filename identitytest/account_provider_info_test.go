package identitytest_test

import (
	"context"
	"crypto/tls"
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

func TestIdentitytestAccountProviderInfoPreservesUnreadNativeResponse(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		status int
		body   string
	}{
		{"metadata", http.StatusOK, `{"providerID":"fixture","providerSubject":"Original subject","tokenVersion":7}`},
		{"denied", http.StatusForbidden, `{"error":"denied"}`},
		{"invalid request", http.StatusBadRequest, `{"error":"invalid_request"}`},
		{"rate limited", http.StatusTooManyRequests, `{"error":"rate_limited"}`},
		{"unavailable", http.StatusServiceUnavailable, `{"error":"unavailable"}`},
		{"redirect", http.StatusTemporaryRedirect, `{"native":"redirect"}`},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			request := accountProviderInfoRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertAccountProviderInfo(t, r, "Account-Original", true)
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
				t.Error("provider info invoked caller redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestAccountProviderInfo(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("provider info read the unavailable native body before handoff", err)
			}
			defer response.Body.Close()
			body, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(body) != scenario.body || response.StatusCode != scenario.status || response.Header.Get("X-Native-Outcome") != "retained" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Location") != "https://foreign.invalid/private" || response.Header.Get("Retry-After") != "7" || len(response.Cookies()) != 1 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("provider info consumed, translated or reconstructed native response custody")
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if calls.Load() != 1 || !bounded || !deadline.Equal(wantDeadline) || response.Request.GetBody != nil || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != originalJar || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
				t.Fatal("provider info changed caller custody, repeated IO or followed a redirect")
			}
		})
	}
}

func TestIdentitytestAccountProviderInfoPreservesOriginalSelectorAndCookie(t *testing.T) {
	for _, accountID := range []identity.AccountID{"a", "Account:Original/part+query?=&%", identity.AccountID(strings.Repeat("A", 128)), "Account-ä"} {
		t.Run(fmt.Sprint(accountID), func(t *testing.T) {
			var calls atomic.Int32
			request := accountProviderInfoRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertAccountProviderInfo(t, r, accountID, true)
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-not-adopted", Path: "/", Secure: true, HttpOnly: true})
			}))
			request.AccountID = accountID
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			request.Client.Transport.(*http.Transport).Protocols = protocols
			for range 2 {
				response, err := identitytest.IdentitytestAccountProviderInfo(t, t.Context(), request)
				if err != nil || response == nil {
					t.Fatal("provider info changed a native valid selector or original cookie", err)
				}
				_ = response.Body.Close()
			}
			if calls.Load() != 2 {
				t.Fatal("provider info did not make exactly the two explicit reads")
			}
		})
	}
}

func TestIdentitytestAccountProviderInfoAnonymousReturnsNativeDenial(t *testing.T) {
	var calls atomic.Int32
	request := accountProviderInfoRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assertAccountProviderInfo(t, r, "Account-Original", false)
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"denied"}`)
	}))
	request.Session = nil
	ambient := &organizationCreateObservedJar{}
	request.Client.Jar = ambient
	response, err := identitytest.IdentitytestAccountProviderInfo(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("anonymous provider-info read did not return native response", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusForbidden || string(body) != `{"error":"denied"}` || calls.Load() != 1 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 {
		t.Fatal("anonymous provider-info read selected ambient authority or translated denial")
	}
}

func TestIdentitytestAccountProviderInfoPreservesConfiguredOrdinaryCookie(t *testing.T) {
	const cookieName = "__Host-project-session"
	var calls atomic.Int32
	request := accountProviderInfoRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		cookie, err := r.Cookie(cookieName)
		if err != nil || cookie.Value != "synthetic-configured-original" || len(r.Cookies()) != 1 {
			t.Error("provider-info read changed legitimate configured ordinary cookie")
		}
	}))
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: cookieName, SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal("cannot construct configured ordinary cookie policy")
	}
	original, err := http.NewRequest(http.MethodPost, request.Origin+"/fixture-signin", nil)
	if err != nil {
		t.Fatal("cannot construct configured fixture origin")
	}
	cookie := &http.Cookie{Name: cookieName, Value: "synthetic-configured-original", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	fixture, err := identitytest.NewSessionFixture(t, &http.Response{StatusCode: http.StatusOK, Request: original,
		TLS: &tls.ConnectionState{HandshakeComplete: true}, Header: http.Header{"Set-Cookie": {cookie.String()}}}, policy)
	if err != nil {
		t.Fatal("cannot adopt configured ordinary cookie")
	}
	request.Session = &fixture
	response, err := identitytest.IdentitytestAccountProviderInfo(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("provider-info read rejected legitimate configured ordinary custody", err)
	}
	_ = response.Body.Close()
	if calls.Load() != 1 {
		t.Fatal("provider-info read did not retain the explicit configured cookie request")
	}
}

func TestIdentitytestAccountProviderInfoPreservesResponseAfterCookieExpiresInFlight(t *testing.T) {
	const nativeBody = `{"providerID":"fixture","providerSubject":"Original subject","tokenVersion":7}`
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "synthetic-inventory-original", session.PersistentSession, time.Now())
	cookie.Expires = time.Now().Add(2 * time.Second).Truncate(time.Second)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fixture-signin" {
			http.SetCookie(w, &cookie)
			return
		}
		assertAccountProviderInfo(t, r, "Account-Original", true)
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
	t.Cleanup(client.Transport.(*http.Transport).CloseIdleConnections)
	signin, err := client.Get(server.URL + "/fixture-signin")
	if err != nil {
		t.Fatal("cannot get short-lived original cookie response")
	}
	defer signin.Body.Close()
	fixture, err := identitytest.NewSessionFixture(t, signin, policy)
	if err != nil {
		t.Fatal("cannot adopt short-lived original cookie", err)
	}
	response, err := identitytest.IdentitytestAccountProviderInfo(t, t.Context(), identitytest.AccountProviderInfoRequest{
		Client: client, Origin: server.URL, Session: &fixture, AccountID: "Account-Original",
	})
	if err != nil || response == nil {
		t.Fatal("provider-info read lost completed native response when sent cookie expired", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(body) != nativeBody {
		t.Fatal("provider-info read consumed or changed native in-flight response")
	}
}

func TestIdentitytestAccountProviderInfoRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.AccountProviderInfoRequest)
	}{
		{"missing account", func(r *identitytest.AccountProviderInfoRequest) { r.AccountID = "" }},
		{"long account", func(r *identitytest.AccountProviderInfoRequest) {
			r.AccountID = identity.AccountID(strings.Repeat("a", 129))
		}},
		{"account whitespace", func(r *identitytest.AccountProviderInfoRequest) { r.AccountID = "account id" }},
		{"unadopted session", func(r *identitytest.AccountProviderInfoRequest) { r.Session = new(identitytest.SessionFixture) }},
		{"foreign cookie origin", func(r *identitytest.AccountProviderInfoRequest) { r.Origin = "https://127.0.0.1:1" }},
		{"foreign host", func(r *identitytest.AccountProviderInfoRequest) { r.Origin = "https://private.invalid:443" }},
		{"HTTP origin", func(r *identitytest.AccountProviderInfoRequest) {
			r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
		}},
		{"origin path", func(r *identitytest.AccountProviderInfoRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.AccountProviderInfoRequest) { r.Origin += "?accountID=another" }},
		{"missing client", func(r *identitytest.AccountProviderInfoRequest) { r.Client = nil }},
		{"unverified TLS", func(r *identitytest.AccountProviderInfoRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *identitytest.AccountProviderInfoRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"HTTP2 protocols", func(r *identitytest.AccountProviderInfoRequest) {
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			protocols.SetHTTP2(true)
			r.Client.Transport.(*http.Transport).Protocols = protocols
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			request := accountProviderInfoRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			scenario.change(&request)
			response, err := identitytest.IdentitytestAccountProviderInfo(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
				t.Fatal("invalid provider-info read reached network or returned a response")
			}
		})
	}
}

func TestIdentitytestAccountProviderInfoRequiresOrdinaryCookieProfile(t *testing.T) {
	for _, name := range []string{"__Host-identity-account-set", "__Host-identity-account-slot-fixture", "__Host-identity_impersonation", "__Host-identity_impersonation_csrf"} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			request := accountProviderInfoRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			policy, err := session.NewCookiePolicy(session.CookieConfig{Name: name, SameSite: http.SameSiteLaxMode})
			if err != nil {
				t.Fatal("cannot construct reserved test cookie policy")
			}
			original, err := http.NewRequest(http.MethodPost, request.Origin+"/fixture-signin", nil)
			if err != nil {
				t.Fatal("cannot construct test fixture origin")
			}
			cookie := &http.Cookie{Name: name, Value: "synthetic-other-session", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
			fixture, err := identitytest.NewSessionFixture(t, &http.Response{StatusCode: http.StatusOK, Request: original,
				TLS: &tls.ConnectionState{HandshakeComplete: true}, Header: http.Header{"Set-Cookie": {cookie.String()}}}, policy)
			if err != nil {
				t.Fatal("cannot adopt reserved test cookie fixture")
			}
			request.Session = &fixture
			response, err := identitytest.IdentitytestAccountProviderInfo(t, t.Context(), request)
			if response != nil {
				_ = response.Body.Close()
			}
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
				t.Fatal("provider-info read did not reject non-ordinary custody before network IO")
			}
		})
	}
}

func TestIdentitytestAccountProviderInfoLifetimeAndCleanup(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		response, err := identitytest.IdentitytestAccountProviderInfo(owner, context.Background(), identitytest.AccountProviderInfoRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("provider-info read accepted absent lifecycle owner")
		}
	}
	if response, err := identitytest.IdentitytestAccountProviderInfo(t, nil, identitytest.AccountProviderInfoRequest{}); response != nil || err == nil {
		t.Fatal("provider-info read accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestAccountProviderInfo(t, ctx, identitytest.AccountProviderInfoRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("provider-info read lost original cancellation")
	}
	var expired identitytest.AccountProviderInfoRequest
	t.Run("fixture lifetime", func(t *testing.T) {
		expired = accountProviderInfoRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("expired fixture reached network") }))
	})
	if response, err := identitytest.IdentitytestAccountProviderInfo(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("provider-info read accepted cleaned-up fixture")
	}
	request := accountProviderInfoRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestAccountProviderInfo(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("provider-info read canceled native body before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("provider-info read failed to bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel provider-info response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close provider-info response")
	}
}

func TestIdentitytestAccountProviderInfoHonorsEarlierDeadlines(t *testing.T) {
	for _, clientTimeout := range []bool{false, true} {
		t.Run(fmt.Sprint(clientTimeout), func(t *testing.T) {
			request := accountProviderInfoRequest(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
			ctx := t.Context()
			if clientTimeout {
				request.Client.Timeout = 50 * time.Millisecond
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
				defer cancel()
			}
			response, err := identitytest.IdentitytestAccountProviderInfo(t, ctx, request)
			if response != nil || err == nil {
				t.Fatal("provider-info read ignored earlier client/context deadline")
			}
			if !clientTimeout && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("provider-info read lost caller deadline result")
			}
			if clientTimeout {
				if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable {
					t.Fatal("provider-info read exposed private transport error")
				}
			}
			if strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), string(request.AccountID)) {
				t.Fatal("provider-info error disclosed transport, selector or cookie custody")
			}
		})
	}
}

func TestIdentitytestAccountProviderInfoPreservesInFlightCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	request := accountProviderInfoRequest(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		cancel()
		<-r.Context().Done()
	}))
	response, err := identitytest.IdentitytestAccountProviderInfo(t, ctx, request)
	if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatal("provider-info read lost in-flight cancellation or repeated native request")
	}
}

func TestIdentitytestAccountProviderInfoTransportFailureIsRedactedAndNotRetried(t *testing.T) {
	var calls atomic.Int32
	request := accountProviderInfoRequest(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("cannot exercise failed native read")
			return
		}
		_ = connection.Close()
	}))
	response, err := identitytest.IdentitytestAccountProviderInfo(t, t.Context(), request)
	if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || response != nil || calls.Load() != 1 {
		t.Fatal("provider-info read repeated failed IO or exposed private transport failure")
	}
	if strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), string(request.AccountID)) {
		t.Fatal("provider-info transport failure disclosed private custody")
	}
}

func TestAccountProviderInfoRequestRedactsCustody(t *testing.T) {
	request := identitytest.AccountProviderInfoRequest{Origin: "private-origin", Session: new(identitytest.SessionFixture), AccountID: "private-account"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if printed != "identitytest.AccountProviderInfoRequest([REDACTED])" {
			t.Fatal("request formatting traversed selector, session or client custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("provider-info request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("provider-info request allowed implicit textual export")
	}
}

func accountProviderInfoRequest(t *testing.T, handler http.Handler) identitytest.AccountProviderInfoRequest {
	t.Helper()
	// This protocol fixture proves cookie transport, not Reference authorization.
	base := sessionGetRequest(t, handler)
	return identitytest.AccountProviderInfoRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, AccountID: "Account-Original"}
}

func assertAccountProviderInfo(t *testing.T, r *http.Request, accountID identity.AccountID, authenticated bool) {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	query := r.URL.Query()
	if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.Method != http.MethodGet || r.ProtoMajor != 1 || r.URL.Path != "/v1/account/provider-info" || r.URL.EscapedPath() != "/v1/account/provider-info" || r.URL.ForceQuery || len(query) != 1 || len(query["accountID"]) != 1 || query.Get("accountID") != string(accountID) {
		t.Error("provider-info read changed native bodyless account selector")
	}
	if authenticated {
		cookie, err := r.Cookie("__Host-identity")
		if err != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 {
			t.Error("provider-info read lost isolated original ordinary cookie")
		}
	} else if len(r.Cookies()) != 0 {
		t.Error("anonymous provider-info read selected a cookie")
	}
	for _, header := range []string{"Origin", "Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
		if len(r.Header.Values(header)) != 0 {
			t.Error("provider-info read added non-native authority or mutation metadata")
		}
	}
}
