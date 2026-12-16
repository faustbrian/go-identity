package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const samlSPLogoutCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"

func TestIdentitytestSAMLSPLogoutStartPreservesOriginalBrowserAndNativeResponse(t *testing.T) {
	for _, status := range []int{200, 303, 400, 403, 409, 429, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			input := samlSPLogoutRequest(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(r.Body)
				var fields map[string]string
				cookies := r.Cookies()
				if err != nil || json.Unmarshal(body, &fields) != nil || len(fields) != 1 || fields["finalRedirect"] != "https://identity.example/signed-out?original=%2f&x=1" {
					t.Error("SP logout changed the closed original finalRedirect body")
				}
				if r.Method != http.MethodPost || r.URL.RequestURI() != "/saml2/Enterprise_SAML-01/logout" || r.ProtoMajor != 1 || r.Host != "identity.example" || r.Header.Get("Origin") != "https://identity.example" || r.Header.Get("X-CSRF-Token") != samlSPLogoutCSRF || r.Header.Get("Idempotency-Key") != "original-saml-sp-logout" || r.Header.Get("Content-Type") != "application/json" {
					t.Error("SP logout changed original method, route, HTTP authority or headers")
				}
				got := map[string]string{}
				for _, cookie := range cookies {
					got[cookie.Name] = cookie.Value
				}
				if len(cookies) != 2 || got["__Host-identity"] != "synthetic-original-session" || got["__Host-identity_csrf"] != samlSPLogoutCSRF || r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" {
					t.Error("SP logout changed the original browser pair or added alternate authority")
				}
				w.Header().Set("Location", "https://idp.invalid/logout?SAMLRequest=synthetic")
				w.Header().Add("Set-Cookie", "__Host-identity=; Path=/; Secure; HttpOnly; Max-Age=0; SameSite=Lax")
				w.Header().Add("Set-Cookie", "__Host-identity_csrf=; Path=/; Secure; Max-Age=0; SameSite=Lax")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"outcome":"native-original","localRevocation":{"committed":false,"reconciliationRequired":true}}`)
			})
			var redirects atomic.Int32
			input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects.Add(1); return errors.New("must not run") }
			originalJar := input.Browser.Jar
			origin, _ := url.Parse(input.Origin)
			before := originalJar.Cookies(origin)
			transport := input.Client.Transport.(*http.Transport)
			originalTLS, originalProtocols, originalHTTP2 := transport.TLSClientConfig, transport.Protocols, transport.HTTP2
			originalNextProtos := append([]string(nil), originalTLS.NextProtos...)
			for range 2 {
				response, err := identitytest.IdentitytestSAMLSPLogoutStart(t, t.Context(), input)
				if err != nil || response == nil {
					t.Fatal("SP logout did not return the original response")
				}
				body, err := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if err != nil || response.StatusCode != status || string(body) != `{"outcome":"native-original","localRevocation":{"committed":false,"reconciliationRequired":true}}` || response.Header.Get("Location") != "https://idp.invalid/logout?SAMLRequest=synthetic" || len(response.Header.Values("Set-Cookie")) != 2 || response.Header.Get("Cache-Control") != "no-store" || response.Request.GetBody != nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("SP logout consumed, followed, translated or made the native result replayable")
				}
			}
			if calls.Load() != 2 || redirects.Load() != 0 || input.Browser.Jar != originalJar || !reflect.DeepEqual(before, originalJar.Cookies(origin)) {
				t.Fatal("SP logout retried, followed IdP navigation or adopted response cookie deletions")
			}
			if input.Client.Transport != transport || transport.TLSClientConfig != originalTLS || transport.Protocols != originalProtocols || transport.HTTP2 != originalHTTP2 || !reflect.DeepEqual(originalTLS.NextProtos, originalNextProtos) {
				t.Fatal("SP logout changed caller-owned TLS or protocol configuration")
			}
		})
	}
}

func TestIdentitytestSAMLSPLogoutStartRejectsUnselectedInputBeforeIO(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.SAMLSPLogoutStartRequest)
	}{
		{"absent browser", func(r *identitytest.SAMLSPLogoutStartRequest) { r.Browser = nil }},
		{"absent jar", func(r *identitytest.SAMLSPLogoutStartRequest) { r.Browser.Jar = nil }},
		{"changed CSRF", func(r *identitytest.SAMLSPLogoutStartRequest) { r.CSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI" }},
		{"absent key", func(r *identitytest.SAMLSPLogoutStartRequest) { r.RequestKey = "" }},
		{"different final origin", func(r *identitytest.SAMLSPLogoutStartRequest) {
			r.FinalRedirect = "https://different.example/signed-out"
		}},
		{"provider path instead of ID", func(r *identitytest.SAMLSPLogoutStartRequest) { r.ProviderID = "Enterprise_SAML-01/logout" }},
		{"fragment final", func(r *identitytest.SAMLSPLogoutStartRequest) { r.FinalRedirect += "#private" }},
		{"HTTP2 opt-in", func(r *identitytest.SAMLSPLogoutStartRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"unverified TLS", func(r *identitytest.SAMLSPLogoutStartRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"extra browser cookie", func(r *identitytest.SAMLSPLogoutStartRequest) {
			u, _ := url.Parse(r.Origin)
			r.Browser.Jar.SetCookies(u, []*http.Cookie{{Name: "extra", Value: "synthetic", Path: "/", Secure: true}})
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			input := samlSPLogoutRequest(t, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
			scenario.change(&input)
			response, err := identitytest.IdentitytestSAMLSPLogoutStart(t, t.Context(), input)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || calls.Load() != 0 {
				t.Fatal("unselected SP logout input reached HTTP or exposed another error")
			}
		})
	}
}

func TestIdentitytestSAMLSPLogoutStartPreservesContextAndRedactsCustody(t *testing.T) {
	input := samlSPLogoutRequest(t, func(http.ResponseWriter, *http.Request) { t.Error("canceled SP logout reached HTTP") })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	response, err := identitytest.IdentitytestSAMLSPLogoutStart(t, ctx, input)
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("SP logout lost original cancellation")
	}
	if _, err := json.Marshal(input); err == nil {
		t.Fatal("SP logout custody serialized implicitly")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		text := fmt.Sprintf(verb, input)
		if strings.Contains(text, samlSPLogoutCSRF) || strings.Contains(text, input.RequestKey) || strings.Contains(text, input.FinalRedirect) || strings.Contains(text, "synthetic-original-session") {
			t.Fatal("SP logout formatting exposed original custody or intent")
		}
	}
}

func TestIdentitytestSAMLSPLogoutStartSupportsExactLoopbackAndEarlierDeadline(t *testing.T) {
	var calls atomic.Int32
	input := samlSPLogoutRequest(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Header.Get("Origin") != "https://"+r.Host {
			t.Error("exact-loopback SP Origin changed")
		}
		if r.URL.Path != "/saml2/Enterprise_SAML-01/logout" {
			t.Error("SP logout route changed")
		}
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	})
	input.ReferenceOrigin = input.Origin
	input.FinalRedirect = input.Origin + "/signed-out"
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	response, err := identitytest.IdentitytestSAMLSPLogoutStart(t, ctx, input)
	if response != nil || !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 1 {
		t.Fatal("SP logout lost earlier context deadline or repeated the uncertain request")
	}
}

func samlSPLogoutRequest(t *testing.T, handler http.HandlerFunc) identitytest.SAMLSPLogoutStartRequest {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	transport := &http.Transport{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
	t.Cleanup(transport.CloseIdleConnections)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(server.URL)
	jar.SetCookies(u, []*http.Cookie{
		{Name: "__Host-identity", Value: "synthetic-original-session", Path: "/", Secure: true, HttpOnly: true},
		{Name: "__Host-identity_csrf", Value: samlSPLogoutCSRF, Path: "/", Secure: true},
	})
	return identitytest.SAMLSPLogoutStartRequest{
		Client: &http.Client{Transport: transport, Timeout: 2 * time.Second}, Origin: server.URL, ReferenceOrigin: "https://identity.example",
		Browser: &http.Client{Jar: jar}, ProviderID: "Enterprise_SAML-01", CSRF: samlSPLogoutCSRF,
		RequestKey: "original-saml-sp-logout", FinalRedirect: "https://identity.example/signed-out?original=%2f&x=1",
	}
}
