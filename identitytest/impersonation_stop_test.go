package identitytest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestIdentitytestImpersonationStopSendsOriginalChildCSRFWithoutKey(t *testing.T) {
	var calls int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "{}" || r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/impersonation/stop" || r.ContentLength != 2 || len(r.Trailer) != 0 {
			t.Error("Stop changed the native exact-child empty POST")
		}
		if r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != impersonationTestChildCSRF || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Idempotency-Key")) != 0 {
			t.Error("Stop exchanged parent/child CSRF or introduced a forbidden key")
		}
		assertImpersonationNoAlternateAuthority(t, r)
		for name, value := range map[string]string{"__Host-identity": "synthetic-parent-cookie", "__Host-identity_impersonation": "synthetic-child-cookie", "__Host-identity_impersonation_csrf": impersonationTestChildCSRF} {
			cookie, cookieErr := r.Cookie(name)
			if cookieErr != nil || cookie.Value != value {
				t.Error("Stop changed the caller's separate parent and child browser custody")
			}
		}
		for _, name := range []string{"__Host-identity_impersonation", "__Host-identity_impersonation_csrf"} {
			http.SetCookie(w, &http.Cookie{Name: name, Path: "/", Secure: true, MaxAge: -1})
		}
		_, _ = io.WriteString(w, `{"stopped":true,"parentResumed":true,"commitOutcome":"committed"}`)
	}))
	t.Cleanup(server.Close)
	client := impersonationTestClient(t, server, true)
	response, err := IdentitytestImpersonationStop(t, t.Context(), ImpersonationStopRequest{Client: client, Origin: server.URL, CSRF: impersonationTestChildCSRF})
	if err != nil || response == nil || response.Request.GetBody != nil || response.Request.Context().Err() != nil {
		t.Fatal("Stop failed or enabled sent-body replay")
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil || string(body) != `{"stopped":true,"parentResumed":true,"commitOutcome":"committed"}` || calls != 1 {
		t.Fatal("Stop consumed, repeated or reinterpreted the original native response")
	}
	origin, _ := url.Parse(server.URL)
	cookies := client.Jar.Cookies(origin)
	if len(cookies) != 1 || cookies[0].Name != "__Host-identity" || cookies[0].Value != "synthetic-parent-cookie" {
		t.Fatal("Stop failed to leave native child-cookie deletion and parent preservation to the supplied jar")
	}
}

func TestIdentitytestImpersonationStopPreservesCallerSelectedRepeatAndNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 403, 409, 421, 429, 503, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != "{}" || r.Header.Get("X-CSRF-Token") != impersonationTestChildCSRF || len(r.Header.Values("Idempotency-Key")) != 0 {
					t.Error("intentional Stop repeat changed original child synchronizer or native wire")
				}
				w.Header().Set("Location", "https://"+r.Host+"/not-selected")
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"stopped":false,"parentResumed":false,"commitOutcome":"unknown"}`)
			}))
			t.Cleanup(server.Close)
			input := ImpersonationStopRequest{Client: impersonationTestClient(t, server, true), Origin: server.URL, CSRF: impersonationTestChildCSRF}
			var redirects int
			input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			for i := range 2 {
				response, err := IdentitytestImpersonationStop(t, t.Context(), input)
				if err != nil || response == nil || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Request.GetBody != nil {
					t.Fatal("Stop interpreted a completed native HTTP result or enabled replay")
				}
				body, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil || string(body) != `{"stopped":false,"parentResumed":false,"commitOutcome":"unknown"}` || calls.Load() != int32(i+1) || redirects != 0 {
					t.Fatal("Stop consumed its response, automatically repeated or followed a redirect")
				}
			}
		})
	}
}

func TestIdentitytestImpersonationStopRejectsInvalidCustodyBeforeIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*ImpersonationStopRequest)
	}{
		{"missing client", func(r *ImpersonationStopRequest) { r.Client = nil }},
		{"missing jar", func(r *ImpersonationStopRequest) { r.Client.Jar = nil }},
		{"typed nil jar", func(r *ImpersonationStopRequest) { r.Client.Jar = (*cookiejar.Jar)(nil) }},
		{"unverified TLS", func(r *ImpersonationStopRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"origin path", func(r *ImpersonationStopRequest) { r.Origin += "/unselected" }},
		{"missing CSRF", func(r *ImpersonationStopRequest) { r.CSRF = "" }},
		{"noncanonical CSRF", func(r *ImpersonationStopRequest) { r.CSRF += "=" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := ImpersonationStopRequest{Client: impersonationTestClient(t, server, true), Origin: server.URL, CSRF: impersonationTestChildCSRF}
			test.change(&input)
			if response, err := IdentitytestImpersonationStop(t, t.Context(), input); response != nil || err == nil || calls.Load() != 0 {
				t.Fatal("Stop accepted invalid original custody or performed IO before validation")
			}
		})
	}
}

func TestIdentitytestImpersonationStopCancellationAndRedaction(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("canceled Stop performed IO") }))
	t.Cleanup(server.Close)
	input := ImpersonationStopRequest{Client: impersonationTestClient(t, server, true), Origin: server.URL, CSRF: impersonationTestChildCSRF}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestImpersonationStop(t, ctx, input); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("Stop lost caller cancellation")
	}
	if response, err := IdentitytestImpersonationStop(nil, t.Context(), input); response != nil || err == nil {
		t.Fatal("Stop accepted a missing test lifecycle owner")
	}
	if response, err := IdentitytestImpersonationStop(t, nil, input); response != nil || err == nil {
		t.Fatal("Stop accepted a missing context")
	}
	assertImpersonationRequestRedacted(t, input)
}

func TestIdentitytestImpersonationStopBoundsResponseLifetimeAndCleansUp(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("owned response", func(t *testing.T) {
		input := ImpersonationStopRequest{Client: impersonationTestClient(t, server, true), Origin: server.URL, CSRF: impersonationTestChildCSRF}
		var err error
		response, err = IdentitytestImpersonationStop(t, t.Context(), input)
		if err != nil || response == nil {
			t.Fatal("Stop failed before returning the caller-owned unread body")
		}
		deadline, ok := response.Request.Context().Deadline()
		if !ok || deadline.IsZero() {
			t.Fatal("Stop left response IO unbounded")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel remaining Stop IO")
	}
	if _, err := io.ReadAll(response.Body); err == nil || strings.Contains(err.Error(), impersonationTestChildCSRF) {
		t.Fatal("test cleanup did not close the Stop response body")
	}
}
