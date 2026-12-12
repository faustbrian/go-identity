package identitytest_test

import (
	"context"
	"crypto/x509"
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

func TestIdentitytestAccountListPreservesOriginalCookieAndUnreadNativeResponse(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		status int
		body   string
	}{
		{"linked account", http.StatusOK, `{"accounts":[{"accountID":"account","provider":"reference-oidc","version":1}]}`},
		{"empty", http.StatusOK, `{"accounts":[]}`},
		{"denied", http.StatusForbidden, `{"error":"denied"}`},
		{"rate limited", http.StatusTooManyRequests, `{"error":"rate_limited"}`},
		{"unavailable", http.StatusServiceUnavailable, `{"error":"unavailable"}`},
		{"redirect", http.StatusTemporaryRedirect, `{"native":"redirect"}`},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			request := accountListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertAccountListWire(t, r, true)
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-replacement", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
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
				t.Error("account list invoked the caller's redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestAccountList(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("account list read the unavailable native body before handoff", err)
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != scenario.body || response.StatusCode != scenario.status || response.Header.Get("X-Native-Outcome") != "retained" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Location") != "https://foreign.invalid/private" || len(response.Cookies()) != 1 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("account list consumed, translated or reconstructed the native response")
			}
			if calls.Load() != 1 || !bounded || !deadline.Equal(wantDeadline) || response.Request.GetBody != nil || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != originalJar || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
				t.Fatal("account list repeated IO or changed caller-owned custody")
			}
			response, err = identitytest.IdentitytestAccountList(t, ctx, request)
			if err != nil || response == nil || calls.Load() != 2 {
				t.Fatal("independent account list lost the original cookie", err)
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestAccountListAnonymousNativeDenial(t *testing.T) {
	const nativeBody = `{"error":"denied"}`
	request := accountListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertAccountListWire(t, r, false)
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, nativeBody)
	}))
	request.Session = nil
	ambient := &organizationCreateObservedJar{}
	request.Client.Jar = ambient
	response, err := identitytest.IdentitytestAccountList(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("account list reclassified anonymous HTTP completion", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusForbidden || string(body) != nativeBody || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 {
		t.Fatal("account list altered native anonymous denial or borrowed ambient custody")
	}
}

func TestIdentitytestAccountListRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.AccountListRequest)
	}{
		{"unadopted session", func(r *identitytest.AccountListRequest) { r.Session = new(identitytest.SessionFixture) }},
		{"foreign cookie origin", func(r *identitytest.AccountListRequest) { r.Origin = "https://127.0.0.1:1" }},
		{"foreign host", func(r *identitytest.AccountListRequest) { r.Origin = "https://fixture.invalid:443" }},
		{"HTTP origin", func(r *identitytest.AccountListRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"origin path", func(r *identitytest.AccountListRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.AccountListRequest) { r.Origin += "?page=1" }},
		{"no client", func(r *identitytest.AccountListRequest) { r.Client = nil }},
		{"unverified TLS", func(r *identitytest.AccountListRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *identitytest.AccountListRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"HTTP2 protocol", func(r *identitytest.AccountListRequest) {
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			protocols.SetHTTP2(true)
			r.Client.Transport.(*http.Transport).Protocols = protocols
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			request := accountListRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			scenario.change(&request)
			response, err := identitytest.IdentitytestAccountList(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
				t.Fatal("invalid account list reached the network or returned a response")
			}
		})
	}
}

func TestIdentitytestAccountListLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		response, err := identitytest.IdentitytestAccountList(owner, context.Background(), identitytest.AccountListRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("account list accepted an absent lifecycle owner")
		}
	}
	if response, err := identitytest.IdentitytestAccountList(t, nil, identitytest.AccountListRequest{}); response != nil || err == nil {
		t.Fatal("account list accepted an absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestAccountList(t, ctx, identitytest.AccountListRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("account list lost the original cancellation")
	}
	var expired identitytest.AccountListRequest
	t.Run("fixture lifetime", func(t *testing.T) {
		expired = accountListRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("cleaned-up fixture reached the network") }))
	})
	if response, err := identitytest.IdentitytestAccountList(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("account list accepted a cleaned-up fixture")
	}
	request := accountListRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestAccountList(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("account list canceled the body before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("account list failed to bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel account list response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the account list response")
	}
}

func TestIdentitytestAccountListHonorsEarlierDeadlinesAndRedactsTransportErrors(t *testing.T) {
	for _, clientTimeout := range []bool{false, true} {
		t.Run(fmt.Sprint(clientTimeout), func(t *testing.T) {
			request := accountListRequest(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
			ctx := t.Context()
			if clientTimeout {
				request.Client.Timeout = 50 * time.Millisecond
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
				defer cancel()
			}
			response, err := identitytest.IdentitytestAccountList(t, ctx, request)
			if response != nil || err == nil {
				t.Fatal("account list ignored an earlier client/context deadline")
			}
			if !clientTimeout && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("account list lost the original context deadline")
			}
			if clientTimeout {
				if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable {
					t.Fatal("account list exposed a private client transport error")
				}
			}
			if strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), "synthetic") {
				t.Fatal("account list disclosed transport or cookie custody")
			}
		})
	}
	request := accountListRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("untrusted TLS reached the handler") }))
	request.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = x509.NewCertPool()
	response, err := identitytest.IdentitytestAccountList(t, t.Context(), request)
	if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || response != nil {
		t.Fatal("account list did not retain fixed transport error semantics")
	}
}

func TestIdentitytestAccountListPreservesResponseAfterCookieExpiresInFlight(t *testing.T) {
	const nativeBody = `{"accounts":[]}`
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "synthetic-inventory-original", session.PersistentSession, time.Now())
	cookie.Expires = time.Now().Truncate(time.Second).Add(3 * time.Second)
	cookie.MaxAge = 3
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fixture-signin" {
			http.SetCookie(w, &cookie)
			return
		}
		assertAccountListWire(t, r, true)
		if !time.Now().Before(cookie.Expires) {
			t.Error("original cookie was not sent before expiry")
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
		t.Fatal("could not obtain the original HTTPS cookie response", err)
	}
	defer signin.Body.Close()
	fixture, err := identitytest.NewSessionFixture(t, signin, policy)
	if err != nil {
		t.Fatal("could not adopt the short-lived original cookie", err)
	}
	response, err := identitytest.IdentitytestAccountList(t, t.Context(), identitytest.AccountListRequest{Client: client, Origin: server.URL, Session: &fixture})
	if err != nil || response == nil {
		t.Fatal("account list discarded the completed native response after cookie expiry", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(body) != nativeBody {
		t.Fatal("account list changed the native in-flight response", err)
	}
}

func TestAccountListRequestRedactsCustody(t *testing.T) {
	request := identitytest.AccountListRequest{Client: &http.Client{}, Origin: "private-origin", Session: new(identitytest.SessionFixture)}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if printed != "identitytest.AccountListRequest([REDACTED])" {
			t.Fatal("account list formatting traversed borrowed custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("account list request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("account list request allowed implicit textual export")
	}
}

func accountListRequest(t *testing.T, handler http.Handler) identitytest.AccountListRequest {
	t.Helper()
	// This protocol fixture proves cookie transport, not Reference authentication.
	// The primary-owned Reference consumer proves the real committed journey.
	base := inventoryRequest(t, handler)
	return identitytest.AccountListRequest{Client: base.Client, Origin: base.Origin, Session: base.Session}
}

func assertAccountListWire(t *testing.T, r *http.Request, signedIn bool) {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.Method != http.MethodGet || r.URL.Path != "/v1/account/list" || r.URL.EscapedPath() != "/v1/account/list" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ProtoMajor != 1 {
		t.Error("account list changed the exact bodyless, queryless HTTP/1 GET")
	}
	for _, header := range []string{"Origin", "Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
		if len(r.Header.Values(header)) != 0 {
			t.Error("account list added authority or metadata outside the native read contract")
		}
	}
	if signedIn {
		cookie, err := r.Cookie("__Host-identity")
		if err != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 {
			t.Error("account list lost the isolated original cookie or adopted a replacement")
		}
	} else if len(r.Header.Values("Cookie")) != 0 {
		t.Error("anonymous account list borrowed ambient authority")
	}
}
